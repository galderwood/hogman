//! Confined static folder HTTP server built on `cap-std 4.0.3`.
//!
//! Security contracts (V1 parity + V2 Blueprint Section 4.3.3):
//! - All filesystem access is strictly confined to a `cap_std::fs::Dir` handle.
//! - Pre-rejects `:`, `\`, NUL (`\0`), `..`, and empty segments BEFORE touching
//!   the filesystem, and rejects trailing `/` on regular files.
//! - Component-wise `noDotfiles` check rejects any path component — AND any
//!   intra-folder symlink target component — starting with `.` (blocks `.git`,
//!   `.git/config`, `.env`, etc.) as well as symlinks escaping the root directory.
//! - On Unix, opens regular files with `O_NONBLOCK | O_NOFOLLOW` via
//!   `cap_std::fs::OpenOptionsExt::custom_flags` and asserts
//!   `metadata.file_type().is_file()` before reading, defeating planted FIFO
//!   deadlocks and TOCTOU symlink swaps cleanly.
//! - Opinionated safe-browsing mode (`v0.2.15`):
//!   - Always serves confined `index.html` for directory requests when present, otherwise
//!     renders a directory listing with `STATIC_SITE_SANDBOX_CSP`.
//!   - `.html`/`.htm`/`.xhtml`/`.svg` (and HTML/SVG MIME types) are served inline with
//!     `STATIC_SITE_SANDBOX_CSP` (strictly omitting `allow-same-origin` so folder HTML/SVG
//!     executes in an opaque origin with zero cookie or same-site access).
//!   - `.xml`/`.js`/`.mjs` (and non-HTML/SVG active MIME types) are served with
//!     `Content-Disposition: attachment` AND `STATIC_SITE_SANDBOX_CSP`.
//!   - Safe media, PDFs, plain text, CSS, and fonts are served inline with baseline hardening
//!     headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
//!     `Origin-Agent-Cluster: ?1`, `Referrer-Policy: same-origin`, zero `Set-Cookie`).
//! - Supports single-range-only `Range:` requests (`206 Partial Content`), rejecting
//!   multi-range amplification with `416 Range Not Satisfiable`, and streams file
//!   bytes in bounded `64 KiB` chunks with cancellation support.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(windows)]
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use cap_std::fs::{Dir, OpenOptions};
use futures_util::stream;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
use hyper::body::Frame;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

#[cfg(unix)]
use crate::unix_sock::{unix_o_nofollow, unix_o_nonblock};
use crate::{HostdError, Result};

/// Maximum symlink hops permitted while walking intra-folder relative symlinks on Unix.
#[cfg(not(windows))]
const MAX_SYMLINK_HOPS: usize = 16;

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Maximum number of directories retained in the Windows real-long-name lookup cache.
#[cfg_attr(not(windows), allow(dead_code))]
const DIR_LONG_NAME_CACHE_MAX_DIRS: usize = 256;

/// Maximum number of entries in a single directory snapshot eligible for caching.
/// Directories exceeding this bound bypass the cache and use a direct scan so memory
/// stays strictly bounded.
#[cfg_attr(not(windows), allow(dead_code))]
const DIR_LONG_NAME_CACHE_MAX_ENTRIES_PER_DIR: usize = 10_000;

/// Maximum total cached unique filename entries across all directories in one
/// [`ConfinedFolderServer`] cache (`I-173`). Keeps worst-case memory strictly bounded
/// even when many large directories are accessed concurrently.
#[cfg_attr(not(windows), allow(dead_code))]
const DIR_LONG_NAME_CACHE_MAX_TOTAL_ENTRIES: usize = 100_000;

/// Minimum age of a directory's `mtime` before its snapshot may be cached.
///
/// Prevents caching a racy snapshot of a directory modified within the filesystem's
/// timestamp update granularity (for example, Windows NTFS's ~15.6 ms `KeQuerySystemTime`
/// tick), ensuring newly created files never suffer stale negative lookups while steady-state
/// directories and repeated 8.3 short-name probes stay cached in O(1).
#[cfg_attr(not(windows), allow(dead_code))]
const DIR_LONG_NAME_CACHE_RACY_WINDOW: Duration = Duration::from_millis(100);

/// Directory metadata stamp used to invalidate cached long-name snapshots on mutation
/// or delete-and-recreate.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DirCacheStamp {
    modified: SystemTime,
    created: Option<SystemTime>,
}

#[cfg(windows)]
#[inline]
fn extract_dir_cache_stamp(meta: &cap_std::fs::Metadata) -> Option<DirCacheStamp> {
    let modified = meta.modified().ok()?.into_std();
    let created = meta.created().ok().map(|t| t.into_std());
    Some(DirCacheStamp { modified, created })
}

#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug)]
struct DirLongNameSnapshot {
    stamp: DirCacheStamp,
    /// Exact UTF-8 long filenames returned by `Dir::entries()` (`cFileName` on Windows).
    exact: HashSet<String>,
    /// Case-folded (`to_lowercase()`) -> first matching exact long filename.
    lower_to_exact: HashMap<String, String>,
    /// Monotonic access tick for bounded LRU eviction.
    last_used: u64,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl DirLongNameSnapshot {
    fn lookup(&self, seg: &str) -> Option<String> {
        if self.exact.contains(seg) {
            return Some(seg.to_owned());
        }
        self.lower_to_exact.get(&seg.to_lowercase()).cloned()
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
enum DirCacheLookup {
    Hit(Option<String>),
    Miss,
}

/// Pure-safe bounded per-directory cache of real long filenames (`cFileName`, never 8.3
/// `cAlternateFileName`) keyed by canonical resolved directory segments under a single
/// [`ConfinedFolderServer`] root and invalidated whenever directory metadata changes.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug)]
struct DirLongNameCache {
    max_dirs: usize,
    max_entries_per_dir: usize,
    max_total_entries: usize,
    racy_window: Duration,
    entries: HashMap<Vec<String>, DirLongNameSnapshot>,
    total_entries: usize,
    tick: u64,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl DirLongNameCache {
    fn new() -> Self {
        Self::with_limits(
            DIR_LONG_NAME_CACHE_MAX_DIRS,
            DIR_LONG_NAME_CACHE_MAX_ENTRIES_PER_DIR,
            DIR_LONG_NAME_CACHE_MAX_TOTAL_ENTRIES,
            DIR_LONG_NAME_CACHE_RACY_WINDOW,
        )
    }

    fn with_limits(
        max_dirs: usize,
        max_entries_per_dir: usize,
        max_total_entries: usize,
        racy_window: Duration,
    ) -> Self {
        Self {
            max_dirs,
            max_entries_per_dir,
            max_total_entries,
            racy_window,
            entries: HashMap::new(),
            total_entries: 0,
            tick: 0,
        }
    }

    fn max_entries_per_dir(&self) -> usize {
        self.max_entries_per_dir
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    fn total_entries(&self) -> usize {
        self.total_entries
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.total_entries = 0;
    }

    fn invalidate(&mut self, dir_key: &[String]) {
        if let Some(removed) = self.entries.remove(dir_key) {
            self.total_entries = self.total_entries.saturating_sub(removed.exact.len());
        }
    }

    fn is_cacheable_stamp(&self, stamp: DirCacheStamp, now: SystemTime) -> bool {
        now.duration_since(stamp.modified)
            .is_ok_and(|age| age >= self.racy_window)
    }

    fn lookup(&mut self, dir_key: &[String], stamp: DirCacheStamp, seg: &str) -> DirCacheLookup {
        if let Some(snap) = self.entries.get_mut(dir_key) {
            if snap.stamp == stamp {
                self.tick = self.tick.wrapping_add(1);
                snap.last_used = self.tick;
                return DirCacheLookup::Hit(snap.lookup(seg));
            }
            if let Some(removed) = self.entries.remove(dir_key) {
                self.total_entries = self.total_entries.saturating_sub(removed.exact.len());
            }
        }
        DirCacheLookup::Miss
    }

    fn insert(&mut self, dir_key: Vec<String>, mut snapshot: DirLongNameSnapshot) {
        let new_entries = snapshot.exact.len();
        if self.max_dirs == 0 || new_entries > self.max_total_entries {
            if let Some(removed) = self.entries.remove(&dir_key) {
                self.total_entries = self.total_entries.saturating_sub(removed.exact.len());
            }
            return;
        }
        if let Some(prev) = self.entries.remove(&dir_key) {
            self.total_entries = self.total_entries.saturating_sub(prev.exact.len());
        }
        while self.entries.len() >= self.max_dirs
            || self.total_entries.saturating_add(new_entries) > self.max_total_entries
        {
            let Some(evict_key) = self
                .entries
                .iter()
                .min_by_key(|(_, snap)| snap.last_used)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(evicted) = self.entries.remove(&evict_key) {
                self.total_entries = self.total_entries.saturating_sub(evicted.exact.len());
            }
        }
        self.tick = self.tick.wrapping_add(1);
        snapshot.last_used = self.tick;
        self.total_entries = self.total_entries.saturating_add(new_entries);
        self.entries.insert(dir_key, snapshot);
    }
}

#[cfg(windows)]
fn lock_dir_cache(cache: &Mutex<DirLongNameCache>) -> std::sync::MutexGuard<'_, DirLongNameCache> {
    match cache.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            let mut guard = poisoned.into_inner();
            guard.clear();
            guard
        }
    }
}

/// Scans real long directory entry names (`Some(utf8_name)` or `None` for non-UTF-8/errored
/// entries) to find an exact match (preferred) or first case-folded match for `seg`, while
/// optionally building a bounded [`DirLongNameSnapshot`] if total entry count stays within
/// `max_entries`.
#[cfg_attr(not(windows), allow(dead_code))]
fn scan_dir_entries_for_segment<I>(
    entries: I,
    seg: &str,
    max_entries: usize,
    stamp: Option<DirCacheStamp>,
) -> (Option<String>, Option<DirLongNameSnapshot>)
where
    I: IntoIterator<Item = Option<String>>,
{
    let seg_lower = seg.to_lowercase();
    let mut matched_name: Option<String> = None;
    let mut exact_found = false;
    let mut exact: Option<HashSet<String>> = stamp.map(|_| HashSet::new());
    let mut lower_to_exact: Option<HashMap<String, String>> = stamp.map(|_| HashMap::new());
    let mut count: usize = 0;

    for item in entries {
        if exact.is_some() {
            count += 1;
            if count > max_entries {
                // Exceeded per-directory cap: drop partial snapshot and fall back to direct scan.
                exact = None;
                lower_to_exact = None;
                if exact_found {
                    break;
                }
            }
        }

        let Some(name) = item else {
            continue;
        };

        if !exact_found {
            if name == seg {
                matched_name = Some(name.clone());
                exact_found = true;
            } else if matched_name.is_none() && name.to_lowercase() == seg_lower {
                matched_name = Some(name.clone());
            }
        }

        if let (Some(exact_set), Some(lower_map)) = (exact.as_mut(), lower_to_exact.as_mut()) {
            let lower = name.to_lowercase();
            lower_map.entry(lower).or_insert_with(|| name.clone());
            exact_set.insert(name);
        } else if exact_found {
            break;
        }
    }

    let snapshot = match (stamp, exact, lower_to_exact) {
        (Some(stamp), Some(exact), Some(lower_to_exact)) => Some(DirLongNameSnapshot {
            stamp,
            exact,
            lower_to_exact,
            last_used: 0,
        }),
        _ => None,
    };
    (matched_name, snapshot)
}

/// Bounded streaming read chunk size (`64 KiB`).
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Default maximum concurrent blocking filesystem operations across one [`ConfinedFolderServer`].
pub const DEFAULT_MAX_FOLDER_BLOCKING_IO: usize = 64;

/// Opaque-origin sandbox Content-Security-Policy applied to directory listings and active
/// web responses (`.html`/`.htm`/`.xhtml`/`.svg` served inline; `.xml`/`.js`/`.mjs` served as
/// attachment).
///
/// Deliberately omits `allow-same-origin` so folder HTML/SVG/JS cannot read cookies or make
/// credentialed same-site requests to other shares while CSS, images, `<video>`, and scripts
/// inside sandboxed pages still work cleanly.
pub const STATIC_SITE_SANDBOX_CSP: &str =
    "sandbox allow-scripts allow-forms allow-popups allow-downloads";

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
    root_identity: crate::config::FolderRootIdentity,
    blocking_io_sem: Arc<Semaphore>,
    #[cfg(windows)]
    dir_name_cache: Arc<Mutex<DirLongNameCache>>,
}

impl fmt::Debug for ConfinedFolderServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfinedFolderServer")
            .finish_non_exhaustive()
    }
}

impl ConfinedFolderServer {
    /// Validates `root_dir` against sensitive/dot-prefixed root bans and symlink traversal
    /// (component-wise + `O_NOFOLLOW` on Unix) using default policy, returning a confined
    /// `cap-std` folder handler in opinionated safe-browsing mode.
    pub fn open(root_dir: &Path) -> Result<Self> {
        Self::open_with_policy(root_dir, &crate::config::TargetValidationPolicy::default())
    }

    /// Validates `root_dir` against `policy` (including `forbidden_folder_roots`, dot-prefixed
    /// components, `$HOME`, system sensitive dirs, and symlink traversal), returning a confined
    /// `cap-std` folder handler in opinionated safe-browsing mode.
    pub fn open_with_policy(
        root_dir: &Path,
        policy: &crate::config::TargetValidationPolicy,
    ) -> Result<Self> {
        let (dir, root_identity) =
            crate::config::open_validated_folder_dir_with_identity(root_dir, policy)?;
        Ok(Self {
            root: Arc::new(dir),
            root_identity,
            blocking_io_sem: Arc::new(Semaphore::new(DEFAULT_MAX_FOLDER_BLOCKING_IO)),
            #[cfg(windows)]
            dir_name_cache: Arc::new(Mutex::new(DirLongNameCache::new())),
        })
    }

    #[cfg(all(windows, test))]
    pub(crate) fn dir_name_cache_len(&self) -> usize {
        lock_dir_cache(&self.dir_name_cache).len()
    }

    /// Returns the opened directory's root identity (`(dev, ino)` on Unix) for `ShareRouteKey`
    /// change detection across live reloads.
    pub(crate) fn root_identity(&self) -> crate::config::FolderRootIdentity {
        self.root_identity
    }

    /// Overrides the maximum concurrent blocking filesystem I/O operations for this folder
    /// server (clamped to `>= 1`).
    pub fn with_max_blocking_io(mut self, max_blocking_io: usize) -> Self {
        self.blocking_io_sem = Arc::new(Semaphore::new(max_blocking_io.max(1)));
        self
    }

    /// Returns the number of currently available blocking filesystem I/O permits.
    pub fn available_blocking_io_permits(&self) -> usize {
        self.blocking_io_sem.available_permits()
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
            let mut resp = plain_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "method not allowed\n",
                None,
            );
            resp.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
            return resp;
        }
        let is_head = *method == Method::HEAD;

        let parsed = match decode_and_validate_request_path(raw_uri_path) {
            Ok(p) => p,
            Err(PathRejectReason::BadRequest) => {
                return plain_response(StatusCode::BAD_REQUEST, "invalid path\n", None);
            }
            Err(PathRejectReason::Forbidden) => {
                return plain_response(StatusCode::NOT_FOUND, "not found\n", None);
            }
        };

        let range_header = req_headers
            .get(header::RANGE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        let root = Arc::clone(&self.root);
        #[cfg(windows)]
        let dir_name_cache = Arc::clone(&self.dir_name_cache);

        // Acquire bounded blocking-I/O permit before entering Tokio's blocking pool so
        // concurrent folder requests cannot saturate blocking threads.
        let io_permit = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return plain_response(StatusCode::FORBIDDEN, "access revoked\n", None);
            }
            res = Arc::clone(&self.blocking_io_sem).acquire_owned() => match res {
                Ok(permit) => permit,
                Err(_) => {
                    return plain_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal filesystem error\n",
                        None,
                    );
                }
            },
        };

        // Run filesystem metadata walk + non-blocking open inside spawn_blocking so
        // async executor threads are never blocked on disk I/O.
        let open_outcome = tokio::task::spawn_blocking(move || {
            let _io_permit = io_permit;
            #[cfg(windows)]
            {
                open_confined_target(
                    &root,
                    &parsed.segments,
                    parsed.trailing_slash,
                    &dir_name_cache,
                )
            }
            #[cfg(not(windows))]
            {
                open_confined_target(&root, &parsed.segments, parsed.trailing_slash)
            }
        })
        .await;

        let target = match open_outcome {
            Ok(Ok(t)) => t,
            Ok(Err(FolderError::BadRequest)) => {
                return plain_response(StatusCode::BAD_REQUEST, "invalid path\n", None);
            }
            Ok(Err(FolderError::NotFound)) => {
                return plain_response(StatusCode::NOT_FOUND, "not found\n", None);
            }
            Ok(Err(FolderError::Forbidden)) => {
                return plain_response(StatusCode::FORBIDDEN, "forbidden\n", None);
            }
            Ok(Err(FolderError::Io(err))) => {
                tracing::warn!(%err, "static folder filesystem error");
                return plain_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal filesystem error\n",
                    None,
                );
            }
            Err(_) => {
                return plain_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal filesystem error\n",
                    None,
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
                builder = apply_folder_security_headers(builder, Some(STATIC_SITE_SANDBOX_CSP));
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
                let is_html_or_svg = is_sandboxed_inline_web_extension(&file_name)
                    || is_sandboxed_inline_web_mime(content_type);
                let is_other_active = !is_html_or_svg
                    && (is_active_web_extension(&file_name) || is_active_web_mime(content_type));
                let attachment_needed = is_other_active;
                let file_csp = if is_html_or_svg || is_other_active {
                    Some(STATIC_SITE_SANDBOX_CSP)
                } else {
                    None
                };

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
                            builder = apply_folder_security_headers(builder, None);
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
                builder = apply_folder_security_headers(builder, file_csp);

                let body = if is_head || length == 0 {
                    empty_body()
                } else {
                    stream_bounded_file(
                        file,
                        start,
                        length,
                        cancel,
                        share_permit,
                        Arc::clone(&self.blocking_io_sem),
                    )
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
    BadRequest,
    NotFound,
    Forbidden,
    Io(io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedRequestPath {
    segments: Vec<String>,
    trailing_slash: bool,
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
/// - empty segments (`//`) including double trailing slashes (`/dir//`)
/// - any component starting with `.` (`noDotfiles`: `.git`, `.env`, etc.)
///
/// Permits a single trailing `/` on directory paths (e.g. `/` or `/subdir/`);
/// trailing `/` on regular files is rejected with `400 Bad Request` during lookup.
fn decode_and_validate_request_path(
    raw_uri_path: &str,
) -> std::result::Result<ParsedRequestPath, PathRejectReason> {
    if !raw_uri_path.starts_with('/') {
        return Err(PathRejectReason::BadRequest);
    }

    let decoded = percent_decode_strict(raw_uri_path).ok_or(PathRejectReason::BadRequest)?;

    if decoded.contains('\0') || decoded.contains('\\') || decoded.contains(':') {
        return Err(PathRejectReason::BadRequest);
    }

    // Root directory request "/" -> empty segment list.
    if decoded == "/" {
        return Ok(ParsedRequestPath {
            segments: Vec::new(),
            trailing_slash: true,
        });
    }

    let (trimmed, trailing_slash) = match decoded.strip_suffix('/') {
        Some(s) => (s, true),
        None => (decoded.as_str(), false),
    };
    if trimmed.is_empty() || trimmed.ends_with('/') {
        return Err(PathRejectReason::BadRequest);
    }

    let mut segments = Vec::new();
    for seg in trimmed[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(PathRejectReason::BadRequest);
        }
        if is_dotfile_component(seg)
            || seg.ends_with('.')
            || seg.ends_with(' ')
            || seg
                .chars()
                .any(|ch| ch.is_ascii_control() || matches!(ch, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return Err(PathRejectReason::Forbidden);
        }
        segments.push(seg.to_owned());
    }
    Ok(ParsedRequestPath {
        segments,
        trailing_slash,
    })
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

/// Returns `true` if `seg` is forbidden as a served path component (dotfiles, Win32 trailing
/// `.` or `' '` stripping bypasses, path separators, NUL, colon/ADS, Win32 forbidden filename
/// characters, or ASCII control characters).
#[inline]
fn is_unsafe_segment(seg: &str) -> bool {
    is_dotfile_component(seg)
        || seg.ends_with('.')
        || seg.ends_with(' ')
        || seg.contains('\0')
        || seg.contains('\\')
        || seg.contains(':')
        || seg
            .chars()
            .any(|ch| ch.is_ascii_control() || matches!(ch, '<' | '>' | '"' | '|' | '?' | '*'))
}

#[cfg(windows)]
#[inline]
fn is_windows_reparse_point(meta: &cap_std::fs::Metadata) -> bool {
    use cap_std::fs::MetadataExt;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

/// Walks every path segment under `root` on Windows using `cap_std::fs::Dir::entries()` real
/// long filenames (blocking NTFS 8.3 short-name dotfile aliases like `SSH~1` -> `.ssh`),
/// accelerated by a bounded per-directory long-name cache invalidated on directory metadata
/// changes (failing closed to a live scan if metadata cannot be read), and rejecting trailing
/// `.`/`' '`, dotfiles, and ANY NTFS reparse point (`FILE_ATTRIBUTE_REPARSE_POINT`, including
/// junctions, symlinks, mount points, and AppExecLinks).
#[cfg(windows)]
fn resolve_confined_segments(
    root: &Dir,
    initial_segments: &[String],
    dir_name_cache: &Mutex<DirLongNameCache>,
) -> std::result::Result<Vec<String>, FolderError> {
    if initial_segments.is_empty() {
        return Ok(Vec::new());
    }

    let mut owned_dir: Option<Dir> = None;
    let mut resolved: Vec<String> = Vec::with_capacity(initial_segments.len());

    for (idx, seg) in initial_segments.iter().enumerate() {
        if seg.is_empty() || seg == "." || seg == ".." || is_unsafe_segment(seg) {
            return Err(FolderError::NotFound);
        }

        let parent: &Dir = owned_dir.as_ref().unwrap_or(root);
        let stamp_before = parent
            .dir_metadata()
            .ok()
            .and_then(|meta| extract_dir_cache_stamp(&meta));

        let (matched_name, from_cache) = match stamp_before {
            Some(stamp) => {
                let (lookup, max_entries) = {
                    let mut cache = lock_dir_cache(dir_name_cache);
                    (
                        cache.lookup(&resolved, stamp, seg),
                        cache.max_entries_per_dir(),
                    )
                };
                match lookup {
                    DirCacheLookup::Hit(matched) => (matched, true),
                    DirCacheLookup::Miss => {
                        let entries = parent.entries().map_err(map_cap_err)?.map(|item| {
                            item.ok().and_then(|e| e.file_name().into_string().ok())
                        });
                        let (matched, snapshot) =
                            scan_dir_entries_for_segment(entries, seg, max_entries, Some(stamp));
                        if let Some(snap) = snapshot {
                            let stamp_after = parent
                                .dir_metadata()
                                .ok()
                                .and_then(|meta| extract_dir_cache_stamp(&meta));
                            if stamp_after == Some(stamp) {
                                let now = SystemTime::now();
                                let mut cache = lock_dir_cache(dir_name_cache);
                                if cache.is_cacheable_stamp(stamp, now) {
                                    cache.insert(resolved.clone(), snap);
                                }
                            }
                        }
                        (matched, false)
                    }
                }
            }
            None => {
                // Fail closed: if `dir_metadata()` / `modified()` failed, bypass the cache
                // completely and perform a direct live scan of real long filenames.
                let entries = parent
                    .entries()
                    .map_err(map_cap_err)?
                    .map(|item| item.ok().and_then(|e| e.file_name().into_string().ok()));
                let (matched, _) = scan_dir_entries_for_segment(entries, seg, 0, None);
                (matched, false)
            }
        };

        let Some(real_long_name) = matched_name else {
            return Err(FolderError::NotFound);
        };
        if is_unsafe_segment(&real_long_name) {
            return Err(FolderError::NotFound);
        }

        let lmeta = match parent.symlink_metadata(&real_long_name) {
            Ok(meta) => meta,
            Err(err) => {
                if from_cache && err.kind() == io::ErrorKind::NotFound {
                    lock_dir_cache(dir_name_cache).invalidate(&resolved);
                }
                return Err(map_cap_err(err));
            }
        };
        if is_windows_reparse_point(&lmeta) {
            return Err(FolderError::NotFound);
        }

        let is_last = idx + 1 == initial_segments.len();
        if !is_last {
            if !lmeta.is_dir() {
                return Err(FolderError::NotFound);
            }
            let next_dir = parent.open_dir(&real_long_name).map_err(map_cap_err)?;
            let dmeta = next_dir.dir_metadata().map_err(map_cap_err)?;
            if is_windows_reparse_point(&dmeta) || !dmeta.is_dir() {
                return Err(FolderError::NotFound);
            }
            owned_dir = Some(next_dir);
        }

        resolved.push(real_long_name);
    }

    Ok(resolved)
}

/// Walks every path segment under `root` via `symlink_metadata` + `read_link_contents`,
/// rejecting dotfiles, trailing `.`/`' '`, symlink escapes outside `root`, symlinks targeting
/// dotfiles, symlink loops, and special filesystem objects (FIFOs, sockets, device nodes).
#[cfg(not(windows))]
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
        if is_unsafe_segment(&seg) {
            return Err(FolderError::NotFound);
        }

        let candidate = join_relative(&resolved, &seg);
        let lmeta = root.symlink_metadata(&candidate).map_err(map_cap_err)?;

        if lmeta.file_type().is_symlink() {
            hops += 1;
            if hops > MAX_SYMLINK_HOPS {
                return Err(FolderError::NotFound);
            }
            let target_path = root
                .read_link_contents(&candidate)
                .map_err(|_| FolderError::NotFound)?;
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
                if part != ".." && is_unsafe_segment(part) {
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

#[cfg(not(windows))]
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

/// Opens a confined regular file under `root` using `O_NONBLOCK | O_NOFOLLOW` on Unix
/// and asserting `metadata.file_type().is_file()` before returning.
fn open_confined_regular_file(
    root: &Dir,
    rel_path: &Path,
    file_name: String,
) -> std::result::Result<OpenedTarget, FolderError> {
    // Open with O_NONBLOCK | O_NOFOLLOW on Unix so planted FIFOs return immediately
    // without blocking for a writer and TOCTOU symlinks fail with ELOOP.
    // On Windows, pass FILE_FLAG_OPEN_REPARSE_POINT and re-check FILE_ATTRIBUTE_REPARSE_POINT
    // on the opened handle so TOCTOU reparse-point swaps never follow a symlink/junction.
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nonblock() | unix_o_nofollow());
    }
    #[cfg(windows)]
    {
        use cap_std::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let cap_file = root.open_with(rel_path, &opts).map_err(|err| {
        match err.kind() {
            io::ErrorKind::NotFound => FolderError::NotFound,
            io::ErrorKind::PermissionDenied => FolderError::Forbidden,
            _ => {
                // On Unix, ELOOP / ENXIO / EOPNOTSUPP on special files or TOCTOU symlinks.
                FolderError::Forbidden
            }
        }
    })?;

    // CRITICAL: Assert `file_type().is_file()` (and non-reparse-point on Windows) on the opened
    // handle before ANY read! Rejects planted FIFOs, devices, sockets, and TOCTOU reparse points.
    let meta = cap_file.metadata().map_err(FolderError::Io)?;
    #[cfg(windows)]
    if is_windows_reparse_point(&meta) {
        return Err(FolderError::NotFound);
    }
    if !meta.file_type().is_file() {
        return Err(FolderError::Forbidden);
    }

    Ok(OpenedTarget::RegularFile {
        file: cap_file.into_std(),
        file_name,
        file_len: meta.len(),
    })
}

fn open_directory_target(
    root: &Dir,
    dir_segments: &[String],
    #[cfg(windows)] dir_name_cache: &Mutex<DirLongNameCache>,
) -> std::result::Result<OpenedTarget, FolderError> {
    let mut index_segments = dir_segments.to_vec();
    index_segments.push("index.html".to_owned());
    #[cfg(windows)]
    let index_resolution = resolve_confined_segments(root, &index_segments, dir_name_cache);
    #[cfg(not(windows))]
    let index_resolution = resolve_confined_segments(root, &index_segments);
    match index_resolution {
        Ok(resolved_index) if !resolved_index.is_empty() => {
            let mut index_rel = PathBuf::new();
            for seg in &resolved_index {
                index_rel.push(seg);
            }
            match root.symlink_metadata(&index_rel) {
                #[cfg(windows)]
                Ok(meta) if is_windows_reparse_point(&meta) => {
                    return Err(FolderError::NotFound);
                }
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(FolderError::Forbidden);
                }
                Ok(meta) if !meta.is_dir() => {
                    match open_confined_regular_file(root, &index_rel, "index.html".to_owned()) {
                        Ok(file_target) => return Ok(file_target),
                        Err(FolderError::NotFound) => {}
                        Err(err) => return Err(err),
                    }
                }
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(map_cap_err(err)),
            }
        }
        Ok(_) | Err(FolderError::NotFound) => {}
        Err(err) => return Err(err),
    }

    let entries = list_safe_dir_entries(root, dir_segments)?;
    let display_path = if dir_segments.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", dir_segments.join("/"))
    };
    Ok(OpenedTarget::Directory {
        display_path,
        entries,
    })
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
    trailing_slash: bool,
    #[cfg(windows)] dir_name_cache: &Mutex<DirLongNameCache>,
) -> std::result::Result<OpenedTarget, FolderError> {
    #[cfg(windows)]
    let resolved = resolve_confined_segments(root, segments, dir_name_cache)?;
    #[cfg(not(windows))]
    let resolved = resolve_confined_segments(root, segments)?;

    if resolved.is_empty() {
        #[cfg(windows)]
        return open_directory_target(root, &[], dir_name_cache);
        #[cfg(not(windows))]
        return open_directory_target(root, &[]);
    }

    let mut rel_path = PathBuf::new();
    for seg in &resolved {
        rel_path.push(seg);
    }

    // Check symlink_metadata first to distinguish directories cleanly without opening a FIFO.
    let lmeta = root.symlink_metadata(&rel_path).map_err(map_cap_err)?;
    #[cfg(windows)]
    if is_windows_reparse_point(&lmeta) {
        return Err(FolderError::NotFound);
    }
    if lmeta.file_type().is_symlink() {
        // TOCTOU: replaced with symlink after resolution!
        return Err(FolderError::Forbidden);
    }
    if lmeta.is_dir() {
        #[cfg(windows)]
        return open_directory_target(root, &resolved, dir_name_cache);
        #[cfg(not(windows))]
        return open_directory_target(root, &resolved);
    }
    if trailing_slash {
        return Err(FolderError::BadRequest);
    }

    let file_name = resolved
        .last()
        .cloned()
        .unwrap_or_else(|| "download".to_owned());
    open_confined_regular_file(root, &rel_path, file_name)
}

fn list_safe_dir_entries(
    root: &Dir,
    dir_segments: &[String],
) -> std::result::Result<Vec<(String, bool)>, FolderError> {
    #[cfg(windows)]
    let sub_dir = if dir_segments.is_empty() {
        None
    } else {
        let mut p = PathBuf::new();
        for seg in dir_segments {
            p.push(seg);
        }
        let d = root.open_dir(&p).map_err(map_cap_err)?;
        let dmeta = d.dir_metadata().map_err(map_cap_err)?;
        if is_windows_reparse_point(&dmeta) || !dmeta.is_dir() {
            return Err(FolderError::NotFound);
        }
        Some(d)
    };
    #[cfg(windows)]
    let target_dir: &Dir = sub_dir.as_ref().unwrap_or(root);

    #[cfg(windows)]
    let iter = target_dir.entries().map_err(map_cap_err)?;

    #[cfg(not(windows))]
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
        if is_unsafe_segment(name) {
            continue;
        }
        #[cfg(windows)]
        {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if is_windows_reparse_point(&meta) {
                continue;
            }
            let Ok(lmeta) = target_dir.symlink_metadata(name) else {
                continue;
            };
            if is_windows_reparse_point(&lmeta) {
                continue;
            }
            if lmeta.file_type().is_file() || lmeta.is_dir() {
                out.push((name.to_owned(), lmeta.is_dir()));
            }
        }
        #[cfg(not(windows))]
        {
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
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Error returned when an HTTP `Range:` header is malformed, multi-range, or unsatisfiable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangeParseError;

fn parse_ascii_u64(raw: &str) -> std::result::Result<u64, RangeParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RangeParseError);
    }
    raw.parse::<u64>().map_err(|_| RangeParseError)
}

/// Parses a single HTTP `Range: bytes=...` header.
///
/// Rejects multi-range amplification (`bytes=0-1, 2-3`), signed integers (`+0`), and unsatisfiable
/// ranges (`RX-21`).
pub fn parse_single_byte_range(
    raw: &str,
    file_len: u64,
) -> std::result::Result<ByteRange, RangeParseError> {
    if file_len == 0 {
        return Err(RangeParseError);
    }
    let trimmed = raw.trim();
    let prefix = trimmed.as_bytes().get(..6).ok_or(RangeParseError)?;
    if !prefix.eq_ignore_ascii_case(b"bytes=") {
        return Err(RangeParseError);
    }
    let rest = &trimmed[6..];

    // Reject multi-range requests (amplification defense).
    if rest.contains(',') {
        return Err(RangeParseError);
    }

    let (start_str, end_str) = rest.split_once('-').ok_or(RangeParseError)?;
    let start_str = start_str.trim();
    let end_str = end_str.trim();

    if start_str.is_empty() {
        // Suffix range: bytes=-N (last N bytes)
        let suffix_len = parse_ascii_u64(end_str)?;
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
        let start = parse_ascii_u64(start_str)?;
        if start >= file_len {
            return Err(RangeParseError);
        }
        Ok(ByteRange {
            start,
            end: file_len - 1,
        })
    } else {
        // Explicit range: bytes=START-END
        let start = parse_ascii_u64(start_str)?;
        let end_req = parse_ascii_u64(end_str)?;
        if start > end_req || start >= file_len {
            return Err(RangeParseError);
        }
        let end = end_req.min(file_len - 1);
        Ok(ByteRange { start, end })
    }
}

/// Streams exactly `length` bytes starting at `offset` in bounded `64 KiB` chunks,
/// holding `share_permit` inside the stream state for the entire streaming body lifetime
/// and acquiring a `blocking_io_sem` permit around every blocking chunk read.
fn stream_bounded_file(
    mut file: std::fs::File,
    offset: u64,
    length: u64,
    cancel: CancellationToken,
    share_permit: Option<OwnedSemaphorePermit>,
    blocking_io_sem: Arc<Semaphore>,
) -> HostdBody {
    let seek_res = if offset > 0 {
        file.seek(SeekFrom::Start(offset))
    } else {
        Ok(0)
    };

    if let Err(err) = seek_res {
        drop(share_permit);
        return stream::once(async move { Err(HostdError::Io(err)) }).pipe_to_box_body();
    }

    let state = (Some(file), length, cancel, share_permit, blocking_io_sem);
    let body_stream = stream::unfold(
        state,
        |(file_opt, remaining, cancel, share_permit, blocking_io_sem)| async move {
            if remaining == 0 || cancel.is_cancelled() {
                drop(share_permit);
                return None;
            }
            let Some(mut file) = file_opt else {
                drop(share_permit);
                return None;
            };
            let io_permit = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    drop(share_permit);
                    return None;
                }
                res = Arc::clone(&blocking_io_sem).acquire_owned() => match res {
                    Ok(permit) => permit,
                    Err(_) => {
                        return Some((
                            Err(HostdError::Io(io::Error::other(
                                "folder blocking I/O semaphore closed",
                            ))),
                            (None, 0, cancel, share_permit, blocking_io_sem),
                        ));
                    }
                },
            };
            let to_read = remaining.min(STREAM_CHUNK_BYTES as u64) as usize;
            let read_res = tokio::task::spawn_blocking(move || {
                let _io_permit = io_permit;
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
                            (Some(file), next_rem, cancel, share_permit, blocking_io_sem),
                        ))
                    }
                }
                Ok(Err(err)) => Some((
                    Err(HostdError::Io(err)),
                    (None, 0, cancel, share_permit, blocking_io_sem),
                )),
                Err(err) => Some((
                    Err(HostdError::Io(io::Error::other(err))),
                    (None, 0, cancel, share_permit, blocking_io_sem),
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

fn apply_folder_security_headers(
    builder: http::response::Builder,
    csp: Option<&'static str>,
) -> http::response::Builder {
    let builder = builder
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::X_FRAME_OPTIONS, "DENY")
        .header("origin-agent-cluster", "?1")
        .header(header::REFERRER_POLICY, "same-origin");
    match csp {
        Some(policy) => builder.header(header::CONTENT_SECURITY_POLICY, policy),
        None => builder,
    }
}

fn plain_response(
    status: StatusCode,
    msg: &'static str,
    csp: Option<&'static str>,
) -> Response<HostdBody> {
    let builder = apply_folder_security_headers(
        Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .header(header::CONTENT_LENGTH, msg.len().to_string()),
        csp,
    );
    builder
        .body(full_body(msg))
        .expect("plain error response build")
}

/// Returns `true` for HTML/SVG file extensions served inline under `STATIC_SITE_SANDBOX_CSP`.
pub fn is_sandboxed_inline_web_extension(file_name: &str) -> bool {
    let ext = Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    matches!(ext.as_deref(), Some("html" | "htm" | "xhtml" | "svg"))
}

/// Returns `true` for HTML/SVG MIME types served inline under `STATIC_SITE_SANDBOX_CSP`.
pub fn is_sandboxed_inline_web_mime(content_type: &str) -> bool {
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(
        mime.as_str(),
        "text/html" | "application/xhtml+xml" | "image/svg+xml"
    )
}

/// Returns `true` for active web document/script file extensions requiring sandbox CSP
/// (and `Content-Disposition: attachment` for non-HTML/SVG `.xml`/`.js`/`.mjs`).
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
        Some("json" | "map") => "application/json",
        Some("txt" | "log") => "text/plain; charset=utf-8",
        Some("md") => "text/markdown; charset=utf-8",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("avif") => "image/avif",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("ttf") => "font/ttf",
        Some("otf") => "font/otf",
        Some("pdf") => "application/pdf",
        Some("mp4" | "m4v") => "video/mp4",
        Some("mov") => "video/quicktime",
        Some("webm") => "video/webm",
        Some("mp3") => "audio/mpeg",
        Some("m4a") => "audio/mp4",
        Some("ogg") => "audio/ogg",
        Some("wav") => "audio/wav",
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
        let href = if *is_dir {
            format!("{prefix}/{name}/")
        } else {
            format!("{prefix}/{name}")
        };
        push_html_escaped(&mut html, &href);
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
    #[cfg(any(unix, windows))]
    use std::sync::atomic::{AtomicU64, Ordering};

    #[cfg(any(unix, windows))]
    static FOLDER_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    #[cfg(any(unix, windows))]
    fn temp_folder_dir(tag: &str) -> PathBuf {
        let n = FOLDER_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hogman-folder-unit-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn path_validation_blocks_traversal_colons_backslashes_nul_double_slash_and_dotfiles() {
        assert_eq!(
            decode_and_validate_request_path("/").unwrap(),
            ParsedRequestPath {
                segments: Vec::new(),
                trailing_slash: true,
            }
        );
        assert_eq!(
            decode_and_validate_request_path("/docs/readme.txt").unwrap(),
            ParsedRequestPath {
                segments: vec!["docs".to_owned(), "readme.txt".to_owned()],
                trailing_slash: false,
            }
        );
        assert_eq!(
            decode_and_validate_request_path("/docs/").unwrap(),
            ParsedRequestPath {
                segments: vec!["docs".to_owned()],
                trailing_slash: true,
            }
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
            "/docs//",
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

    #[cfg(unix)]
    #[tokio::test]
    async fn static_site_mode_serves_index_html_and_inline_assets_with_baseline_headers() {
        let base = temp_folder_dir("static-site");
        let root = base.join("site");
        std::fs::create_dir_all(root.join("subdir")).unwrap();
        std::fs::create_dir_all(root.join("gallery")).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();

        let root_index =
            b"<!doctype html><link rel=\"stylesheet\" href=\"/style.css\"><h1>Home</h1>";
        let sub_index = b"<!doctype html><h1>Subdir</h1>";
        std::fs::write(root.join("index.html"), root_index).unwrap();
        std::fs::write(root.join("subdir/index.html"), sub_index).unwrap();
        std::fs::write(root.join("style.css"), b"body { color: #222; }").unwrap();
        std::fs::write(root.join("app.js"), b"console.log('ok');").unwrap();
        std::fs::write(root.join("feed.xml"), b"<feed/>").unwrap();
        std::fs::write(root.join("clip.mp4"), b"0123456789abcdef").unwrap();
        std::fs::write(root.join("logo.svg"), b"<svg></svg>").unwrap();
        std::fs::write(root.join("gallery/photo.png"), b"PNGDATA").unwrap();
        std::fs::write(root.join(".env"), b"SECRET=1").unwrap();
        std::fs::write(root.join(".git/config"), b"[core]\n").unwrap();

        let server = ConfinedFolderServer::open(&root).unwrap();
        let cancel = CancellationToken::new();
        let empty = HeaderMap::new();

        // 1. `/` and `/subdir/` and `/subdir` auto-serve `index.html` inline WITH opaque sandbox CSP (no allow-same-origin).
        assert!(
            !STATIC_SITE_SANDBOX_CSP.contains("allow-same-origin"),
            "STATIC_SITE_SANDBOX_CSP must never include allow-same-origin"
        );
        for (req_path, expected_body) in [
            ("/", root_index.as_slice()),
            ("/subdir/", sub_index.as_slice()),
            ("/subdir", sub_index.as_slice()),
        ] {
            let resp = server
                .serve_request(&Method::GET, req_path, &empty, cancel.clone())
                .await;
            assert_eq!(resp.status(), StatusCode::OK, "path {req_path}");
            assert_eq!(
                resp.headers().get(header::CONTENT_TYPE).unwrap(),
                "text/html; charset=utf-8"
            );
            assert!(
                resp.headers().get(header::CONTENT_DISPOSITION).is_none(),
                "safe-browsing mode must serve HTML {req_path} inline under opaque sandbox CSP"
            );
            assert_eq!(
                resp.headers()
                    .get(header::CONTENT_SECURITY_POLICY)
                    .expect("HTML must carry STATIC_SITE_SANDBOX_CSP"),
                STATIC_SITE_SANDBOX_CSP,
                "safe-browsing mode must apply opaque sandbox CSP on {req_path}"
            );
            assert_eq!(
                resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
                "nosniff"
            );
            assert_eq!(resp.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
            assert_eq!(resp.headers().get("origin-agent-cluster").unwrap(), "?1");
            assert_eq!(
                resp.headers().get(header::REFERRER_POLICY).unwrap(),
                "same-origin"
            );
            assert!(resp.headers().get(header::SET_COOKIE).is_none());
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(&body[..], expected_body);
        }

        // 2. Active-content split:
        //    - `.svg` serves inline + STATIC_SITE_SANDBOX_CSP
        //    - `.js` and `.xml` serve as `Content-Disposition: attachment` + STATIC_SITE_SANDBOX_CSP
        //    - `.css` and `.mp4` serve inline + baseline headers (no sandbox CSP)
        for (asset_path, expected_mime, expect_attachment, expect_sandbox_csp) in [
            ("/style.css", "text/css; charset=utf-8", false, false),
            ("/logo.svg", "image/svg+xml", false, true),
            ("/app.js", "text/javascript; charset=utf-8", true, true),
            ("/feed.xml", "application/xml", true, true),
            ("/clip.mp4", "video/mp4", false, false),
        ] {
            let resp = server
                .serve_request(&Method::GET, asset_path, &empty, cancel.clone())
                .await;
            assert_eq!(resp.status(), StatusCode::OK, "asset {asset_path}");
            assert_eq!(
                resp.headers().get(header::CONTENT_TYPE).unwrap(),
                expected_mime
            );
            if expect_attachment {
                let disp = resp
                    .headers()
                    .get(header::CONTENT_DISPOSITION)
                    .expect("non-HTML/SVG active web file must emit Content-Disposition: attachment")
                    .to_str()
                    .unwrap();
                assert!(disp.starts_with("attachment;"), "got {disp:?}");
            } else {
                assert!(
                    resp.headers().get(header::CONTENT_DISPOSITION).is_none(),
                    "expected inline serving for {asset_path}"
                );
            }
            if expect_sandbox_csp {
                let csp = resp
                    .headers()
                    .get(header::CONTENT_SECURITY_POLICY)
                    .expect("active web asset must include STATIC_SITE_SANDBOX_CSP")
                    .to_str()
                    .unwrap();
                assert_eq!(csp, STATIC_SITE_SANDBOX_CSP);
                assert!(!csp.contains("allow-same-origin"));
            } else {
                assert!(
                    resp.headers()
                        .get(header::CONTENT_SECURITY_POLICY)
                        .is_none()
                );
            }
            assert_eq!(
                resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
                "nosniff"
            );
            assert_eq!(resp.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
            assert_eq!(resp.headers().get("origin-agent-cluster").unwrap(), "?1");
            assert_eq!(
                resp.headers().get(header::REFERRER_POLICY).unwrap(),
                "same-origin"
            );
            assert!(resp.headers().get(header::SET_COOKIE).is_none());
        }

        // 3. Single-range 206 streaming works on `.mp4`; multi-range fails with 416.
        let mut range_hdrs = HeaderMap::new();
        range_hdrs.insert(header::RANGE, HeaderValue::from_static("bytes=0-3"));
        let r206 = server
            .serve_request(&Method::GET, "/clip.mp4", &range_hdrs, cancel.clone())
            .await;
        assert_eq!(r206.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            r206.headers().get(header::CONTENT_RANGE).unwrap(),
            "bytes 0-3/16"
        );
        let bytes = r206.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&bytes[..], b"0123");

        let mut multi_hdrs = HeaderMap::new();
        multi_hdrs.insert(header::RANGE, HeaderValue::from_static("bytes=0-1, 2-3"));
        let r416 = server
            .serve_request(&Method::GET, "/clip.mp4", &multi_hdrs, cancel.clone())
            .await;
        assert_eq!(r416.status(), StatusCode::RANGE_NOT_SATISFIABLE);

        // 4. Subdirectory without `index.html` always renders `Index of /gallery` with STATIC_SITE_SANDBOX_CSP.
        let gal = server
            .serve_request(&Method::GET, "/gallery/", &empty, cancel.clone())
            .await;
        assert_eq!(gal.status(), StatusCode::OK);
        assert_eq!(
            gal.headers().get(header::CONTENT_SECURITY_POLICY).unwrap(),
            STATIC_SITE_SANDBOX_CSP
        );
        let gal_html =
            String::from_utf8(gal.into_body().collect().await.unwrap().to_bytes().to_vec())
                .unwrap();
        assert!(gal_html.contains("Index of /gallery"), "got: {gal_html}");
        assert!(gal_html.contains("photo.png"), "got: {gal_html}");

        // 5. Trailing slash on a regular file MUST be rejected with 400 Bad Request.
        let bad_trailing = server
            .serve_request(&Method::GET, "/style.css/", &empty, cancel.clone())
            .await;
        assert_eq!(bad_trailing.status(), StatusCode::BAD_REQUEST);

        // 6. Dotfiles remain blocked in safe-browsing mode.
        for dot in ["/.env", "/.git/config"] {
            let resp = server
                .serve_request(&Method::GET, dot, &empty, cancel.clone())
                .await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn directory_without_index_renders_index_of_root_and_download_only_enforces_strict_mode()
    {
        let base = temp_folder_dir("listing-and-split");
        let listing_root = base.join("files");
        std::fs::create_dir_all(listing_root.join("docs")).unwrap();
        std::fs::write(listing_root.join("readme.txt"), b"hello").unwrap();
        std::fs::write(listing_root.join("script.mjs"), b"export const x = 1;").unwrap();
        std::fs::write(listing_root.join("data.xml"), b"<doc/>").unwrap();
        std::fs::write(listing_root.join("doc.xhtml"), b"<html/>").unwrap();
        std::fs::write(listing_root.join("page.htm"), b"<b>hi</b>").unwrap();
        std::fs::write(listing_root.join("report.pdf"), b"%PDF-1.4").unwrap();

        let cancel = CancellationToken::new();
        let empty = HeaderMap::new();

        // 1. Directory without `index.html` always renders `Index of /` with STATIC_SITE_SANDBOX_CSP.
        let listing_srv = ConfinedFolderServer::open(&listing_root).unwrap();
        let resp = listing_srv
            .serve_request(&Method::GET, "/", &empty, cancel.clone())
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_SECURITY_POLICY).unwrap(),
            STATIC_SITE_SANDBOX_CSP
        );
        let html = String::from_utf8(
            resp.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(html.contains("Index of /"), "got: {html}");
        assert!(html.contains("readme.txt"), "got: {html}");
        assert!(html.contains("href=\"/docs/\""), "got: {html}");

        // 2. Non-HTML/SVG active types (.mjs, .xml) MUST emit Content-Disposition: attachment + STATIC_SITE_SANDBOX_CSP.
        for active in ["/script.mjs", "/data.xml"] {
            let resp = listing_srv
                .serve_request(&Method::GET, active, &empty, cancel.clone())
                .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let disp = resp
                .headers()
                .get(header::CONTENT_DISPOSITION)
                .expect("non-HTML/SVG active file must emit Content-Disposition: attachment")
                .to_str()
                .unwrap();
            assert!(disp.starts_with("attachment;"), "got {disp:?}");
            assert_eq!(
                resp.headers().get(header::CONTENT_SECURITY_POLICY).unwrap(),
                STATIC_SITE_SANDBOX_CSP
            );
            assert_eq!(
                resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
                "nosniff"
            );
            assert_eq!(resp.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
            assert_eq!(resp.headers().get("origin-agent-cluster").unwrap(), "?1");
            assert_eq!(
                resp.headers().get(header::REFERRER_POLICY).unwrap(),
                "same-origin"
            );
        }

        // 3. HTML variants (.xhtml, .htm) serve inline + STATIC_SITE_SANDBOX_CSP.
        for html_file in ["/doc.xhtml", "/page.htm"] {
            let resp = listing_srv
                .serve_request(&Method::GET, html_file, &empty, cancel.clone())
                .await;
            assert_eq!(resp.status(), StatusCode::OK);
            assert!(resp.headers().get(header::CONTENT_DISPOSITION).is_none());
            assert_eq!(
                resp.headers().get(header::CONTENT_SECURITY_POLICY).unwrap(),
                STATIC_SITE_SANDBOX_CSP
            );
        }

        // 4. Safe plain text and PDF serve inline with baseline headers and no sandbox CSP.
        for safe_file in ["/readme.txt", "/report.pdf"] {
            let resp = listing_srv
                .serve_request(&Method::GET, safe_file, &empty, cancel.clone())
                .await;
            assert_eq!(resp.status(), StatusCode::OK);
            assert!(resp.headers().get(header::CONTENT_DISPOSITION).is_none());
            assert!(resp.headers().get(header::CONTENT_SECURITY_POLICY).is_none());
            assert_eq!(
                resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
                "nosniff"
            );
            assert_eq!(resp.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn static_site_index_html_refuses_escaping_symlink_dotfile_symlink_and_planted_fifo() {
        let base = temp_folder_dir("index-confinement");
        let outside = base.join("outside.html");
        std::fs::write(&outside, b"<h1>SECRET OUTSIDE</h1>").unwrap();

        let root = base.join("site");
        std::fs::create_dir_all(root.join("escape")).unwrap();
        std::fs::create_dir_all(root.join("dotlink")).unwrap();
        std::fs::create_dir_all(root.join("fifodir")).unwrap();
        std::fs::write(root.join(".env"), b"SECRET=1").unwrap();

        // 1. Escaping symlink as `index.html` must NEVER be served!
        std::os::unix::fs::symlink("../../outside.html", root.join("escape/index.html")).unwrap();
        // 2. Dotfile-targeting symlink as `index.html` must NEVER be served!
        std::os::unix::fs::symlink("../.env", root.join("dotlink/index.html")).unwrap();
        // 3. Planted FIFO as `index.html` must NEVER deadlock (O_NONBLOCK | O_NOFOLLOW -> 403)!
        let fifo_status = std::process::Command::new("mkfifo")
            .arg(root.join("fifodir/index.html"))
            .status()
            .expect("mkfifo should run");
        assert!(fifo_status.success());

        let server = ConfinedFolderServer::open(&root).unwrap();
        let cancel = CancellationToken::new();
        let empty = HeaderMap::new();

        for (dir_path, secret) in [("/escape/", "SECRET OUTSIDE"), ("/dotlink/", "SECRET=1")] {
            let resp = server
                .serve_request(&Method::GET, dir_path, &empty, cancel.clone())
                .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let body = String::from_utf8(
                resp.into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .to_vec(),
            )
            .unwrap();
            assert!(
                !body.contains(secret),
                "confined index.html leaked secret on {dir_path}: {body}"
            );
            assert!(
                body.contains("Index of"),
                "unsafe index.html symlink must fall back cleanly to directory listing: {body}"
            );
            assert!(
                !body.contains("index.html"),
                "escaping/dotfile index.html symlink must be hidden from listing: {body}"
            );
        }

        let fifo_resp = tokio::time::timeout(
            Duration::from_millis(500),
            server.serve_request(&Method::GET, "/fifodir/", &empty, cancel.clone()),
        )
        .await
        .expect("planted FIFO index.html must NEVER block/deadlock");
        assert_eq!(fifo_resp.status(), StatusCode::FORBIDDEN);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn blocking_io_semaphore_bounds_concurrent_folder_reads_and_releases_permits() {
        let base = temp_folder_dir("blocking-io-cap");
        let root = base.join("site");
        std::fs::create_dir_all(&root).unwrap();
        // > 2 * STREAM_CHUNK_BYTES (64 KiB) so streaming exercises multiple spawn_blocking reads.
        let payload = vec![b'A'; 200 * 1024];
        std::fs::write(root.join("big.bin"), &payload).unwrap();

        let server = Arc::new(
            ConfinedFolderServer::open(&root)
                .unwrap()
                .with_max_blocking_io(2),
        );
        assert_eq!(server.available_blocking_io_permits(), 2);

        let mut tasks = Vec::new();
        for _ in 0..8 {
            let srv = Arc::clone(&server);
            tasks.push(tokio::spawn(async move {
                let resp = srv
                    .serve_request(
                        &Method::GET,
                        "/big.bin",
                        &HeaderMap::new(),
                        CancellationToken::new(),
                    )
                    .await;
                assert_eq!(resp.status(), StatusCode::OK);
                let body = resp.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(body.len(), 200 * 1024);
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        assert_eq!(
            server.available_blocking_io_permits(),
            2,
            "all blocking I/O permits must be released after concurrent downloads finish"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn rx21_parse_single_byte_range_is_case_insensitive_and_rejects_signed_numbers() {
        assert_eq!(
            parse_single_byte_range("Bytes=0-3", 10),
            Ok(ByteRange { start: 0, end: 3 })
        );
        assert_eq!(
            parse_single_byte_range("ByTeS=-4", 10),
            Ok(ByteRange { start: 6, end: 9 })
        );
        assert_eq!(
            parse_single_byte_range("bYtEs=5-", 10),
            Ok(ByteRange { start: 5, end: 9 })
        );

        for bad in [
            "bytes=+0-3",
            "bytes=0-+3",
            "bytes=-+3",
            "bytes=+0-",
            "bytes= 0 - +5",
        ] {
            assert_eq!(
                parse_single_byte_range(bad, 10),
                Err(RangeParseError),
                "signed/malformed range {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn path_validation_rejects_trailing_dot_space_and_win32_forbidden_chars() {
        for forbidden in [
            "/x.txt.",
            "/x.txt%20",
            "/x.txt ",
            "/sub./file.txt",
            "/sub%20/file.txt",
            "/a<b.txt",
            "/a>b.txt",
            "/a\"b.txt",
            "/a|b.txt",
            "/a%3fb.txt",
            "/a*b.txt",
            "/ctrl%07.txt",
        ] {
            assert_eq!(
                decode_and_validate_request_path(forbidden),
                Err(PathRejectReason::Forbidden),
                "path {forbidden:?} must be rejected as Forbidden (404)"
            );
        }

        // Interior spaces and normal dots remain allowed.
        assert_eq!(
            decode_and_validate_request_path("/my%20docs/file%20v1.txt").unwrap(),
            ParsedRequestPath {
                segments: vec!["my docs".to_owned(), "file v1.txt".to_owned()],
                trailing_slash: false,
            }
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_folder_blocks_8_3_short_name_dotfiles_trailing_dot_space_and_junctions() {
        let base = temp_folder_dir("win-confinement");
        let outside = base.join("outside");
        let root = base.join("share");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(root.join(".ssh")).unwrap();
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(root.join("site")).unwrap();

        std::fs::write(outside.join("secret.txt"), b"OUTSIDE SECRET").unwrap();
        std::fs::write(root.join(".ssh").join("id_ed25519"), b"PRIVATE KEY").unwrap();
        std::fs::write(root.join(".ssh").join("x"), b"DOTFILE SECRET").unwrap();
        std::fs::write(root.join("x.txt"), b"x payload").unwrap();
        std::fs::write(root.join("hello.txt"), b"hello windows share").unwrap();
        std::fs::write(root.join("sub").join("nested.txt"), b"nested ok").unwrap();
        std::fs::write(root.join("site").join("index.html"), b"<h1>WinSite</h1>").unwrap();

        // Plant an NTFS directory junction escaping outside the shared root.
        let link_out = root.join("link_out");
        let mklink_status = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                link_out.to_str().unwrap(),
                outside.to_str().unwrap(),
            ])
            .status()
            .expect("cmd /c mklink /J should execute");
        assert!(mklink_status.success(), "mklink /J failed: {mklink_status:?}");

        // Query actual NTFS 8.3 short alias for `.ssh` if enabled on this volume (`dir /a /x`).
        let mut short_aliases = vec!["SSH~1".to_owned(), "ssh~1".to_owned()];
        let mut observed_os_alias: Option<String> = None;
        if let Ok(output) = std::process::Command::new("cmd")
            .args(["/c", "dir", "/a", "/x", root.to_str().unwrap()])
            .output()
        {
            let listing = String::from_utf8_lossy(&output.stdout);
            for line in listing.lines() {
                if line.trim_end().ends_with(" .ssh") {
                    for token in line.split_whitespace() {
                        if token.contains('~') {
                            observed_os_alias = Some(token.to_owned());
                            if !short_aliases.iter().any(|s| s == token) {
                                short_aliases.push(token.to_owned());
                            }
                        }
                    }
                }
            }
        }
        // When the test volume generates an NTFS 8.3 short name, confirm the raw OS really DOES
        // resolve `<alias>\x` to `.ssh\x` so the 404 assertions below prove genuine blocking!
        if let Some(ref alias) = observed_os_alias {
            assert!(
                root.join(alias).join("x").exists(),
                "expected NTFS 8.3 alias {alias}\\x to exist at raw OS layer"
            );
        }

        let server = ConfinedFolderServer::open(&root).unwrap();
        let cancel = CancellationToken::new();
        let empty = HeaderMap::new();

        // 1. Direct dotfile AND 8.3 short-name dotfile aliases MUST return 404 Not Found.
        for alias in &short_aliases {
            for target_file in ["x", "id_ed25519"] {
                let req = format!("/{alias}/{target_file}");
                let resp = server
                    .serve_request(&Method::GET, &req, &empty, cancel.clone())
                    .await;
                assert_eq!(
                    resp.status(),
                    StatusCode::NOT_FOUND,
                    "8.3 short-name dotfile request {req:?} MUST return 404"
                );
            }
        }
        for dot_req in ["/.ssh/x", "/.ssh/id_ed25519", "/.ssh/"] {
            let resp = server
                .serve_request(&Method::GET, dot_req, &empty, cancel.clone())
                .await;
            assert_eq!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "dotfile request {dot_req:?} MUST return 404"
            );
        }

        // 2. Trailing dot and trailing space requests MUST return 404 Not Found.
        for trailing_req in ["/x.txt.", "/x.txt%20", "/sub./nested.txt", "/sub%20/nested.txt"] {
            let resp = server
                .serve_request(&Method::GET, trailing_req, &empty, cancel.clone())
                .await;
            assert_eq!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "trailing dot/space request {trailing_req:?} MUST return 404"
            );
        }

        // 3. NTFS junction escape MUST return 404 Not Found (never reading outside!).
        for junction_req in ["/link_out/secret.txt", "/link_out/", "/link_out"] {
            let resp = server
                .serve_request(&Method::GET, junction_req, &empty, cancel.clone())
                .await;
            assert_eq!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "NTFS junction request {junction_req:?} MUST return 404"
            );
        }

        // 4. Legitimate files (exact & case-insensitive real long names) and index.html serve 200 OK!
        for (req_path, expected_body) in [
            ("/hello.txt", b"hello windows share".as_slice()),
            ("/HELLO.TXT", b"hello windows share".as_slice()),
            ("/x.txt", b"x payload".as_slice()),
            ("/sub/nested.txt", b"nested ok".as_slice()),
            ("/site/", b"<h1>WinSite</h1>".as_slice()),
        ] {
            let resp = server
                .serve_request(&Method::GET, req_path, &empty, cancel.clone())
                .await;
            assert_eq!(resp.status(), StatusCode::OK, "expected 200 for {req_path}");
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(&body[..], expected_body, "body mismatch for {req_path}");
        }

        // 5. Directory listing shows normal entries and hides `.ssh` and `link_out`.
        let list_resp = server
            .serve_request(&Method::GET, "/", &empty, cancel.clone())
            .await;
        assert_eq!(list_resp.status(), StatusCode::OK);
        let html = String::from_utf8(
            list_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(html.contains("hello.txt"), "listing missing hello.txt: {html}");
        assert!(html.contains("x.txt"), "listing missing x.txt: {html}");
        assert!(html.contains("sub/"), "listing missing sub/: {html}");
        assert!(!html.contains(".ssh"), "listing leaked .ssh: {html}");
        assert!(!html.contains("link_out"), "listing leaked NTFS junction link_out: {html}");

        // Clean up junction before remove_dir_all.
        let _ = std::fs::remove_dir(&link_out);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn dir_long_name_cache_enforces_exact_preference_invalidation_bounds_and_racy_window() {
        let base_time = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let stamp_v1 = DirCacheStamp {
            modified: base_time,
            created: Some(base_time),
        };
        let stamp_v2 = DirCacheStamp {
            modified: base_time + Duration::from_millis(50),
            created: Some(base_time),
        };
        let stamp_recreated = DirCacheStamp {
            modified: base_time,
            created: Some(base_time + Duration::from_secs(1)),
        };

        let mut cache = DirLongNameCache::with_limits(2, 4, 16, Duration::from_millis(100));

        // 1. Racy-mtime window: timestamps within 100ms of `now` (or in the future) are NOT cached.
        assert!(!cache.is_cacheable_stamp(stamp_v1, base_time + Duration::from_millis(50)));
        assert!(!cache.is_cacheable_stamp(stamp_v2, base_time));
        assert!(cache.is_cacheable_stamp(stamp_v1, base_time + Duration::from_millis(100)));

        // 2. Scan within per-directory entry cap builds snapshot; exact match beats case-folded.
        let entries = vec![
            Some(".ssh".to_owned()),
            Some("Readme.txt".to_owned()),
            Some("readme.txt".to_owned()),
            Some("sub".to_owned()),
        ];
        let (matched, snap) =
            scan_dir_entries_for_segment(entries, "readme.txt", 4, Some(stamp_v1));
        assert_eq!(matched.as_deref(), Some("readme.txt"));
        let snap = snap.expect("directory within entry cap must produce cache snapshot");
        cache.insert(Vec::new(), snap);
        assert_eq!(cache.len(), 1);

        // Exact hit, case-insensitive hit, and cached negative hit for 8.3 short alias (`SSH~1`).
        assert_eq!(
            cache.lookup(&[], stamp_v1, "readme.txt"),
            DirCacheLookup::Hit(Some("readme.txt".to_owned()))
        );
        assert_eq!(
            cache.lookup(&[], stamp_v1, "Readme.txt"),
            DirCacheLookup::Hit(Some("Readme.txt".to_owned()))
        );
        assert_eq!(
            cache.lookup(&[], stamp_v1, "README.TXT"),
            DirCacheLookup::Hit(Some("Readme.txt".to_owned()))
        );
        assert_eq!(
            cache.lookup(&[], stamp_v1, "SSH~1"),
            DirCacheLookup::Hit(None),
            "8.3 short-name alias must return a cached negative Hit(None) without rescanning"
        );

        // 3. Invalidation on modified timestamp change and on created timestamp change.
        assert_eq!(cache.lookup(&[], stamp_v2, "readme.txt"), DirCacheLookup::Miss);
        assert_eq!(cache.len(), 0, "stale entry must be evicted on stamp mismatch");

        let (_, snap2) = scan_dir_entries_for_segment(
            vec![Some("a.txt".to_owned())],
            "a.txt",
            4,
            Some(stamp_v1),
        );
        cache.insert(vec!["dir1".to_owned()], snap2.unwrap());
        assert_eq!(
            cache.lookup(&["dir1".to_owned()], stamp_recreated, "a.txt"),
            DirCacheLookup::Miss
        );

        // 4. Total cached directory bound (`max_dirs = 2`) evicts LRU directory.
        for name in ["d1", "d2", "d3"] {
            let (_, snap_i) = scan_dir_entries_for_segment(
                vec![Some(format!("{name}.txt"))],
                &format!("{name}.txt"),
                4,
                Some(stamp_v1),
            );
            cache.insert(vec![name.to_owned()], snap_i.unwrap());
            if name == "d2" {
                // Touch d1 so d2 becomes LRU before inserting d3.
                assert_eq!(
                    cache.lookup(&["d1".to_owned()], stamp_v1, "d1.txt"),
                    DirCacheLookup::Hit(Some("d1.txt".to_owned()))
                );
            }
        }
        assert_eq!(cache.len(), 2, "cache must stay bounded at max_dirs");
        assert_eq!(
            cache.lookup(&["d2".to_owned()], stamp_v1, "d2.txt"),
            DirCacheLookup::Miss,
            "LRU directory d2 must be evicted"
        );
        assert_eq!(
            cache.lookup(&["d1".to_owned()], stamp_v1, "d1.txt"),
            DirCacheLookup::Hit(Some("d1.txt".to_owned()))
        );
        assert_eq!(
            cache.lookup(&["d3".to_owned()], stamp_v1, "d3.txt"),
            DirCacheLookup::Hit(Some("d3.txt".to_owned()))
        );

        // 5. Per-directory entry cap (`max_entries = 4`): 5 entries bypasses caching cleanly
        //    while still finding the requested target.
        let oversized = vec![
            Some("f1.txt".to_owned()),
            Some("f2.txt".to_owned()),
            None,
            Some("f4.txt".to_owned()),
            Some("Target.TXT".to_owned()),
        ];
        let (over_match, over_snap) =
            scan_dir_entries_for_segment(oversized, "target.txt", 4, Some(stamp_v1));
        assert_eq!(over_match.as_deref(), Some("Target.TXT"));
        assert!(
            over_snap.is_none(),
            "directory exceeding per-dir entry cap MUST NOT be cached"
        );
    }

    #[test]
    fn dir_long_name_cache_enforces_total_entries_budget_lru_eviction_and_oversized_skip() {
        let base_time = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let stamp_v1 = DirCacheStamp {
            modified: base_time,
            created: Some(base_time),
        };
        let stamp_v2 = DirCacheStamp {
            modified: base_time + Duration::from_secs(1),
            created: Some(base_time),
        };
        let make_snap = |prefix: &str, count: usize, stamp: DirCacheStamp| {
            let entries: Vec<Option<String>> = (0..count)
                .map(|i| Some(format!("{prefix}_{i}.txt")))
                .collect();
            let (_, snap) =
                scan_dir_entries_for_segment(entries, "missing.txt", count.max(1), Some(stamp));
            snap.expect("snapshot built")
        };

        // Total budget = 6 entries across up to 8 directories.
        let mut cache = DirLongNameCache::with_limits(8, 10, 6, Duration::from_millis(100));
        cache.insert(vec!["d1".to_owned()], make_snap("d1", 2, stamp_v1));
        cache.insert(vec!["d2".to_owned()], make_snap("d2", 2, stamp_v1));
        cache.insert(vec!["d3".to_owned()], make_snap("d3", 2, stamp_v1));
        assert_eq!(cache.len(), 3);
        assert_eq!(cache.total_entries(), 6);

        // Touch d1 so LRU order (oldest -> newest) is d2, d3, d1.
        assert_eq!(
            cache.lookup(&["d1".to_owned()], stamp_v1, "d1_0.txt"),
            DirCacheLookup::Hit(Some("d1_0.txt".to_owned()))
        );

        // Inserting d4 with 4 entries must evict BOTH d2 and d3 (4 entries freed) to keep
        // total_entries = 2 (d1) + 4 (d4) = 6 <= budget while retaining MRU d1.
        cache.insert(vec!["d4".to_owned()], make_snap("d4", 4, stamp_v1));
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.total_entries(), 6);
        assert_eq!(
            cache.lookup(&["d2".to_owned()], stamp_v1, "d2_0.txt"),
            DirCacheLookup::Miss
        );
        assert_eq!(
            cache.lookup(&["d3".to_owned()], stamp_v1, "d3_0.txt"),
            DirCacheLookup::Miss
        );
        assert_eq!(
            cache.lookup(&["d1".to_owned()], stamp_v1, "d1_1.txt"),
            DirCacheLookup::Hit(Some("d1_1.txt".to_owned()))
        );
        assert_eq!(
            cache.lookup(&["d4".to_owned()], stamp_v1, "d4_3.txt"),
            DirCacheLookup::Hit(Some("d4_3.txt".to_owned()))
        );

        // Oversized snapshot (7 > 6) for a new dir is skipped without evicting or corrupting accounting.
        cache.insert(vec!["huge".to_owned()], make_snap("huge", 7, stamp_v1));
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.total_entries(), 6);
        assert_eq!(
            cache.lookup(&["huge".to_owned()], stamp_v1, "huge_0.txt"),
            DirCacheLookup::Miss
        );
        assert_eq!(
            cache.lookup(&["d1".to_owned()], stamp_v1, "d1_0.txt"),
            DirCacheLookup::Hit(Some("d1_0.txt".to_owned()))
        );

        // Overwriting d4 with a smaller snapshot (1 entry) decrements total_entries accurately.
        cache.insert(vec!["d4".to_owned()], make_snap("d4", 1, stamp_v2));
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.total_entries(), 3);

        // Stale-stamp lookup and explicit invalidate decrement total_entries accurately.
        assert_eq!(
            cache.lookup(&["d1".to_owned()], stamp_v2, "d1_0.txt"),
            DirCacheLookup::Miss
        );
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.total_entries(), 1);

        cache.invalidate(&["d4".to_owned()]);
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.total_entries(), 0);

        // clear() resets total_entries to 0.
        cache.insert(vec!["d5".to_owned()], make_snap("d5", 3, stamp_v1));
        assert_eq!(cache.total_entries(), 3);
        cache.clear();
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.total_entries(), 0);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_folder_long_name_cache_populates_blocks_8_3_and_invalidates_on_change() {
        let base = temp_folder_dir("win-dir-cache");
        let root = base.join("share");
        std::fs::create_dir_all(root.join(".ssh")).unwrap();
        std::fs::write(root.join(".ssh").join("x"), b"DOTFILE SECRET").unwrap();
        std::fs::write(root.join("alpha.txt"), b"alpha-v1").unwrap();

        // Wait past DIR_LONG_NAME_CACHE_RACY_WINDOW (100ms) so root's mtime is cacheable.
        tokio::time::sleep(Duration::from_millis(150)).await;

        let server = ConfinedFolderServer::open(&root).unwrap();
        let cancel = CancellationToken::new();
        let empty = HeaderMap::new();
        assert_eq!(server.dir_name_cache_len(), 0);

        // First request populates cache for root.
        let r1 = server
            .serve_request(&Method::GET, "/alpha.txt", &empty, cancel.clone())
            .await;
        assert_eq!(r1.status(), StatusCode::OK);
        assert_eq!(
            server.dir_name_cache_len(),
            1,
            "steady-state directory should populate the Windows long-name cache"
        );

        // Second request (case-insensitive) and 8.3 short-name probe hit populated cache.
        let r2 = server
            .serve_request(&Method::GET, "/ALPHA.TXT", &empty, cancel.clone())
            .await;
        assert_eq!(r2.status(), StatusCode::OK);
        let r_short = server
            .serve_request(&Method::GET, "/SSH~1/x", &empty, cancel.clone())
            .await;
        assert_eq!(r_short.status(), StatusCode::NOT_FOUND);

        // Mutating the directory (create new file + delete alpha.txt) advances NTFS mtime and
        // invalidates the cached snapshot cleanly.
        tokio::time::sleep(Duration::from_millis(30)).await;
        std::fs::write(root.join("beta.txt"), b"beta-new").unwrap();
        std::fs::remove_file(root.join("alpha.txt")).unwrap();

        let r_beta = server
            .serve_request(&Method::GET, "/beta.txt", &empty, cancel.clone())
            .await;
        assert_eq!(
            r_beta.status(),
            StatusCode::OK,
            "newly created file must be visible immediately after mtime invalidation"
        );
        let body = r_beta.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"beta-new");

        let r_deleted = server
            .serve_request(&Method::GET, "/alpha.txt", &empty, cancel.clone())
            .await;
        assert_eq!(
            r_deleted.status(),
            StatusCode::NOT_FOUND,
            "deleted file must return 404 after invalidation"
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
