//! Cross-platform path validation, strict Unicode NFC enforcement, and full Unicode 17.0.0
//! canonical caseless collision detection (`Unicode §3.13 D145`) for `hogman-send`.
//!
//! Protects against:
//! - Path traversal (`..`, `.`, leading/trailing `/`, empty segments, `\` or `:`)
//! - Dotfile overwrites (ALL leading `.` segments are rejected fail-closed on the wire)
//! - Control / BiDi / zero-width display spoofing (`hogman_dag::is_forbidden_display_char`)
//! - Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`,
//!   `CONIN$`, `CONOUT$`), Win32 forbidden filename characters (`<`, `>`, `"`, `|`, `?`, `*`),
//!   and trailing `.` or ASCII space `' '`
//! - APFS Unicode normalization collisions (rejects all non-NFC segments fail-closed)
//! - APFS / NTFS / HFS+ case-folding collisions including ASCII (`A.txt`/`a.txt`),
//!   non-ASCII (`Ä.txt`/`ä.txt`), German sharp S (`ß.txt`/`SS.txt`), Greek final sigma
//!   (`ς.txt`/`Σ.txt`), Turkish dotted I (`İ.txt`/`i\u{0307}.txt`), and ligatures (`ﬁ.txt`/`fi.txt`)
//! - File-vs-directory prefix collisions (`foo` vs `foo/bar`) and inconsistent directory casing
//!   (`Dir/a.txt` vs `dir/b.txt`).

use std::collections::{HashMap, HashSet};

use hogman_dag::is_forbidden_display_char;
use unicode_normalization::UnicodeNormalization;

use crate::casefold_table::push_casefolded_char;
use crate::wire::{ManifestEntry, TransferKind};
use crate::{Result, SendError};

/// Maximum total UTF-8 byte length of a relative path in `TransferManifest`.
pub const MAX_REL_PATH_BYTES: usize = 4096;

/// Maximum UTF-8 byte length of a single path segment (POSIX/APFS/NTFS filename ceiling).
pub const MAX_SEGMENT_BYTES: usize = 255;

/// Maximum path segment depth (number of `/`-separated components).
pub const MAX_PATH_DEPTH: usize = 32;

/// Returns `true` iff `seg` matches a Windows reserved DOS or console device name (`CON`, `PRN`,
/// `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`, `CONIN$`, `CONOUT$`), case-insensitively, either
/// bare or before the first `.` (with trailing ASCII spaces on the stem trimmed, matching Win32
/// `CreateFile` semantics).
pub(crate) fn is_windows_reserved_device_name(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg).trim_end_matches(' ');
    if stem.len() < 3 || stem.len() > 7 || !stem.is_ascii() {
        return false;
    }
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "CONIN$"
            | "CONOUT$"
    )
}

/// Computes the Unicode Standard §3.13 D145 Canonical Caseless Matching key
/// `NFD(toCasefold(NFD(seg)))` using full Unicode 17.0.0 `CaseFolding.txt` (`C` + `F`)
/// mappings and `unicode-normalization`.
///
/// Two segments produce equal keys iff they are canonically caseless-equivalent — catching
/// ASCII (`A`/`a`), non-ASCII (`Ä`/`ä`), German sharp S (`ß`/`SS`), Greek final sigma
/// (`ς`/`Σ`), Turkish dotted capital I (`İ`/`i\u{0307}`), ligatures (`ﬁ`/`fi`), and
/// canonically equivalent sequences (`caf\u{00e9}`/`cafe\u{0301}`).
pub fn canonical_casefold_segment(seg: &str) -> String {
    let mut folded = String::with_capacity(seg.len());
    for ch in seg.nfd() {
        push_casefolded_char(ch, &mut folded);
    }
    folded.nfd().collect()
}

/// Strictly validates a single filename / directory path segment on the wire.
pub fn validate_send_segment(seg: &str) -> Result<()> {
    if seg.is_empty() {
        return Err(SendError::Framing("path segment must not be empty".to_owned()));
    }
    if seg.len() > MAX_SEGMENT_BYTES {
        return Err(SendError::Framing(format!(
            "path segment length {} exceeds maximum {MAX_SEGMENT_BYTES} bytes",
            seg.len()
        )));
    }
    if seg == "." || seg == ".." {
        return Err(SendError::Framing(format!(
            "path segment {seg:?} is forbidden"
        )));
    }
    if seg.starts_with('.') {
        return Err(SendError::Framing(
            "dot-prefixed path segments are forbidden in hogman-send".to_owned(),
        ));
    }
    if seg.ends_with('.') || seg.ends_with(' ') {
        return Err(SendError::Framing(
            "path segments must not end with '.' or space".to_owned(),
        ));
    }
    for ch in seg.chars() {
        if ch == '\0'
            || ch == '/'
            || ch == '\\'
            || ch == ':'
            || matches!(ch, '<' | '>' | '"' | '|' | '?' | '*')
            || ch.is_ascii_control()
            || is_forbidden_display_char(ch)
        {
            return Err(SendError::Framing(format!(
                "path segment contains forbidden character U+{:04X}",
                ch as u32
            )));
        }
    }
    if is_windows_reserved_device_name(seg) {
        return Err(SendError::Framing(
            "path segment matches a Windows reserved device name".to_owned(),
        ));
    }
    if !unicode_normalization::is_nfc(seg) {
        return Err(SendError::Framing(
            "path segment is not in Unicode NFC normalization form".to_owned(),
        ));
    }
    Ok(())
}

/// Strictly validates a `TransferOffer::root_name` (a single validated path segment).
pub fn validate_send_root_name(root_name: &str) -> Result<()> {
    validate_send_segment(root_name)
}

/// Strictly validates a relative path (`/`-separated) and returns its validated segments.
pub fn validate_send_rel_path(rel_path: &str) -> Result<Vec<&str>> {
    if rel_path.is_empty() {
        return Err(SendError::Framing("relative path must not be empty".to_owned()));
    }
    if rel_path.len() > MAX_REL_PATH_BYTES {
        return Err(SendError::Framing(format!(
            "relative path length {} exceeds maximum {MAX_REL_PATH_BYTES} bytes",
            rel_path.len()
        )));
    }
    if rel_path.starts_with('/') || rel_path.ends_with('/') {
        return Err(SendError::Framing(
            "relative path must not have leading or trailing '/'".to_owned(),
        ));
    }

    let segments: Vec<&str> = rel_path.split('/').collect();
    if segments.is_empty() || segments.len() > MAX_PATH_DEPTH {
        return Err(SendError::Framing(format!(
            "relative path depth {} out of bounds (1..={MAX_PATH_DEPTH})",
            segments.len()
        )));
    }
    for &seg in &segments {
        validate_send_segment(seg)?;
    }
    Ok(segments)
}

/// Validates every file entry and empty directory path in a manifest against:
/// - `root_name` containment (`File` vs `Folder`)
/// - strict per-segment rules (dotfiles, traversal, control/BiDi, Windows reserved names, NFC)
/// - exact duplicates AND full Unicode 17.0.0 canonical caseless (`D145`) duplicates
/// - file-vs-directory prefix collisions (under canonical caseless keys)
/// - directory-segment case mismatches (`Dir/a.txt` vs `dir/b.txt`).
pub fn validate_manifest_entries(
    kind: TransferKind,
    root_name: &str,
    entries: &[ManifestEntry],
    empty_dirs: &[String],
) -> Result<()> {
    validate_send_root_name(root_name)?;

    match kind {
        TransferKind::File => {
            if entries.len() != 1 || !empty_dirs.is_empty() {
                return Err(SendError::Framing(
                    "File transfer manifest must contain exactly 1 entry and 0 empty dirs"
                        .to_owned(),
                ));
            }
            if entries[0].rel_path != root_name {
                return Err(SendError::Framing(
                    "File transfer manifest entry rel_path must equal root_name".to_owned(),
                ));
            }
        }
        TransferKind::Folder => {
            if entries.is_empty() && empty_dirs.is_empty() {
                return Err(SendError::Framing(
                    "Folder transfer manifest must contain at least one file or empty dir"
                        .to_owned(),
                ));
            }
        }
    }

    let mut seen_exact: HashSet<&str> = HashSet::with_capacity(entries.len() + empty_dirs.len());
    let mut seen_folded_files: HashSet<Vec<String>> = HashSet::with_capacity(entries.len());
    // Maps canonical-casefolded dir path -> exact NFC dir path segments to reject inconsistent
    // casing across entries (e.g. `Dir/a.txt` alongside `dir/b.txt`).
    let mut seen_folded_dirs: HashMap<Vec<String>, Vec<String>> = HashMap::new();
    let mut seen_folded_empty_dirs: HashSet<Vec<String>> = HashSet::with_capacity(empty_dirs.len());

    for entry in entries {
        let segments = validate_send_rel_path(&entry.rel_path)?;
        if kind == TransferKind::Folder {
            if segments[0] != root_name {
                return Err(SendError::Framing(
                    "Folder transfer entry must be nested under root_name".to_owned(),
                ));
            }
            if segments.len() < 2 {
                return Err(SendError::Framing(
                    "Folder transfer file entry cannot equal root_name itself".to_owned(),
                ));
            }
        }

        if !seen_exact.insert(entry.rel_path.as_str()) {
            return Err(SendError::Framing(format!(
                "duplicate manifest path {:?}",
                entry.rel_path
            )));
        }

        let folded: Vec<String> = segments
            .iter()
            .map(|s| canonical_casefold_segment(s))
            .collect();

        if seen_folded_files.contains(&folded) {
            return Err(SendError::Framing(format!(
                "manifest path {:?} collides under Unicode case folding with another file",
                entry.rel_path
            )));
        }
        if seen_folded_dirs.contains_key(&folded) {
            return Err(SendError::Framing(format!(
                "manifest file {:?} collides with a directory path",
                entry.rel_path
            )));
        }

        // Check & record all parent directory prefixes.
        for prefix_len in 1..folded.len() {
            let folded_prefix = folded[..prefix_len].to_vec();
            if seen_folded_files.contains(&folded_prefix) {
                return Err(SendError::Framing(format!(
                    "manifest path {:?} has directory prefix colliding with a file",
                    entry.rel_path
                )));
            }
            if seen_folded_empty_dirs.contains(&folded_prefix) {
                return Err(SendError::Framing(format!(
                    "manifest path {:?} descends into a declared empty directory",
                    entry.rel_path
                )));
            }
            let exact_prefix: Vec<String> = segments[..prefix_len]
                .iter()
                .map(|s| (*s).to_owned())
                .collect();
            if let Some(prev_exact) = seen_folded_dirs.get(&folded_prefix) {
                if prev_exact != &exact_prefix {
                    return Err(SendError::Framing(format!(
                        "manifest path {:?} has directory prefix colliding under Unicode case folding",
                        entry.rel_path
                    )));
                }
            } else {
                seen_folded_dirs.insert(folded_prefix, exact_prefix);
            }
        }

        seen_folded_files.insert(folded);
    }

    for dir_path in empty_dirs {
        let segments = validate_send_rel_path(dir_path)?;
        if segments[0] != root_name {
            return Err(SendError::Framing(
                "Folder transfer empty_dir must be nested under root_name".to_owned(),
            ));
        }

        if !seen_exact.insert(dir_path.as_str()) {
            return Err(SendError::Framing(format!(
                "duplicate manifest empty_dir {:?}",
                dir_path
            )));
        }

        let folded: Vec<String> = segments
            .iter()
            .map(|s| canonical_casefold_segment(s))
            .collect();

        if seen_folded_files.contains(&folded) {
            return Err(SendError::Framing(format!(
                "manifest empty_dir {:?} collides with a file path",
                dir_path
            )));
        }
        if seen_folded_dirs.contains_key(&folded) {
            return Err(SendError::Framing(format!(
                "manifest empty_dir {:?} collides with an existing or non-empty directory",
                dir_path
            )));
        }

        for prefix_len in 1..folded.len() {
            let folded_prefix = folded[..prefix_len].to_vec();
            if seen_folded_files.contains(&folded_prefix) {
                return Err(SendError::Framing(format!(
                    "manifest empty_dir {:?} has parent prefix colliding with a file",
                    dir_path
                )));
            }
            if seen_folded_empty_dirs.contains(&folded_prefix) {
                return Err(SendError::Framing(format!(
                    "manifest empty_dir {:?} descends into another empty directory",
                    dir_path
                )));
            }
            let exact_prefix: Vec<String> = segments[..prefix_len]
                .iter()
                .map(|s| (*s).to_owned())
                .collect();
            if let Some(prev_exact) = seen_folded_dirs.get(&folded_prefix) {
                if prev_exact != &exact_prefix {
                    return Err(SendError::Framing(format!(
                        "manifest empty_dir {:?} has directory prefix colliding under Unicode case folding",
                        dir_path
                    )));
                }
            } else {
                seen_folded_dirs.insert(folded_prefix, exact_prefix);
            }
        }

        let exact_dir: Vec<String> = segments.iter().map(|s| (*s).to_owned()).collect();
        seen_folded_dirs.insert(folded.clone(), exact_dir);
        seen_folded_empty_dirs.insert(folded);
    }

    Ok(())
}
