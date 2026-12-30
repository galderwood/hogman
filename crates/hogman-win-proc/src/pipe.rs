//! Authenticated local Windows Named Pipe transport, deterministic per-`(role, SID, state_dir)`
//! pipe naming, and strict private-pipe SDDL validation (`I-156`).
//!
//! Security model:
//! - Pipe names are deterministically derived via domain-separated BLAKE3 over
//!   `(role, current_user_sid, normalized_state_dir)` into `\\.\pipe\hogman-{role}-{32-hex}`,
//!   eliminating cross-user and multi-instance collisions.
//! - Listeners bind their initial instance with `FILE_FLAG_FIRST_PIPE_INSTANCE` (failing closed
//!   with [`WinProcError::PipeAlreadyHeld`] if another process pre-squatted the name),
//!   `PIPE_REJECT_REMOTE_CLIENTS` on every instance, and a protected owner-only DACL
//!   (`D:P(A;;GA;;;{user_sid})(A;;GA;;;S-1-5-18)(A;;GA;;;S-1-5-32-544)`).
//! - Listeners create the replacement listening instance BEFORE processing each accepted
//!   connection (zero accept gap) and verify every peer via `GetNamedPipeClientProcessId` ->
//!   `verify_pid_matches_current_user` (exact same `TokenUser` SID, `TokenIsAppContainer == 0`,
//!   `TokenIntegrityLevel >= 0x2000`).
//! - Clients always open with `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` (preventing rogue
//!   server `ImpersonateNamedPipeClient`) and enforce **double server verification** BEFORE
//!   returning: (A) `GetSecurityInfo(SE_KERNEL_OBJECT)` owner + protected private DACL check,
//!   and (B) `GetNamedPipeServerProcessId` -> `verify_pid_matches_current_user`.
//!
//! Pure-Rust naming, validation, and SDDL verification compile and unit-test on all platforms
//! with zero `unsafe` code; audited Win32 FFI lives strictly under `#[cfg(windows)]`.

use std::path::Path;

use crate::{BUILTIN_ADMINS_SID, SYSTEM_SID, WinProcError, validate_sid_string};

/// Required local named-pipe namespace prefix on Windows (`\\.\pipe\`).
pub const WINDOWS_LOCAL_PIPE_PREFIX: &str = r"\\.\pipe\";

/// Maximum permitted length (in UTF-16 code units) of a Windows named pipe path.
pub const MAX_WINDOWS_PIPE_NAME_CHARS: usize = 256;

/// Domain separation prefix for deterministic Windows named-pipe derivation (`v1`).
const WIN_PIPE_NAME_DOMAIN_PREFIX: &[u8] = b"hogman-win-pipe-v1\0";

/// Canonical role of a Hogman local Windows named pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WindowsPipeRole {
    /// Read-only daemon snapshot pipe (`daemon.sock` equivalent).
    DaemonSnapshot,
    /// Bidirectional local daemon control IPC pipe (`ipc.sock` equivalent).
    LocalIpc,
}

impl WindowsPipeRole {
    /// Returns the canonical lowercase role tag embedded in the pipe name and BLAKE3 preimage.
    pub const fn tag(self) -> &'static str {
        match self {
            Self::DaemonSnapshot => "daemon",
            Self::LocalIpc => "ipc",
        }
    }
}

/// Validates that `name` strictly targets the local Windows named-pipe namespace
/// (`\\.\pipe\<single-segment>`), fits within [`MAX_WINDOWS_PIPE_NAME_CHARS`], and contains no
/// path separators, traversal segments, NUL bytes, or ASCII control characters.
pub fn validate_windows_pipe_name(name: &str) -> Result<(), WinProcError> {
    if name.encode_utf16().count() > MAX_WINDOWS_PIPE_NAME_CHARS {
        return Err(WinProcError::InvalidPipeName(format!(
            "Windows pipe name exceeds {MAX_WINDOWS_PIPE_NAME_CHARS} UTF-16 characters"
        )));
    }
    let Some(tail) = name.strip_prefix(WINDOWS_LOCAL_PIPE_PREFIX) else {
        return Err(WinProcError::InvalidPipeName(format!(
            "Windows pipe name '{name}' must start with '{WINDOWS_LOCAL_PIPE_PREFIX}'"
        )));
    };
    if tail.is_empty()
        || tail == "."
        || tail.contains("..")
        || tail.contains('\\')
        || tail.contains('/')
        || tail.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return Err(WinProcError::InvalidPipeName(format!(
            "invalid Windows pipe name '{name}'"
        )));
    }
    Ok(())
}

/// Pure-Rust normalizer for a Windows state directory string prior to pipe-name derivation:
/// strips leading `\\?\` / `\\?\UNC\` verbatim prefixes, converts `/` to `\`, lexically collapses
/// `.` / `..` / repeated `\`, strips trailing `\` (except drive root `x:\`), and lowercases ASCII.
pub fn normalize_windows_state_dir_str(raw: &str) -> String {
    let stripped = if let Some(rest) = raw.strip_prefix(r"\\?\") {
        if let Some(unc) = rest
            .strip_prefix(r"UNC\")
            .or_else(|| rest.strip_prefix(r"unc\"))
            .or_else(|| rest.strip_prefix("UNC/"))
            .or_else(|| rest.strip_prefix("unc/"))
        {
            format!(r"\\{unc}")
        } else {
            let bytes = rest.as_bytes();
            if bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && (bytes[2] == b'\\' || bytes[2] == b'/')
            {
                rest.to_owned()
            } else {
                raw.to_owned()
            }
        }
    } else {
        raw.to_owned()
    };

    let backslashed = stripped.replace('/', "\\");
    let bytes = backslashed.as_bytes();

    // Case 1: Drive-rooted path `X:\...`
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let parts = collapse_lexical_segments(&backslashed[3..], true);
        if parts.is_empty() {
            return format!("{drive}:\\");
        }
        return format!("{drive}:\\{}", parts.join("\\")).to_ascii_lowercase();
    }

    // Case 2: UNC path `\\server\share...`
    if let Some(unc_tail) = backslashed.strip_prefix(r"\\") {
        let mut raw_segs = unc_tail.split('\\').filter(|s| !s.is_empty());
        if let (Some(server), Some(share)) = (raw_segs.next(), raw_segs.next()) {
            let rest_str = raw_segs.collect::<Vec<_>>().join("\\");
            let parts = collapse_lexical_segments(&rest_str, true);
            if parts.is_empty() {
                return format!(r"\\{server}\{share}").to_ascii_lowercase();
            }
            return format!(r"\\{server}\{share}\{}", parts.join("\\")).to_ascii_lowercase();
        }
    }

    // Case 3: Rooted or relative fallback path.
    let leading_sep = backslashed.starts_with('\\');
    let parts = collapse_lexical_segments(&backslashed, leading_sep);
    if leading_sep {
        format!("\\{}", parts.join("\\")).to_ascii_lowercase()
    } else {
        parts.join("\\").to_ascii_lowercase()
    }
}

fn collapse_lexical_segments(tail: &str, clamp_at_root: bool) -> Vec<&str> {
    let mut parts: Vec<&str> = Vec::new();
    for seg in tail.split('\\') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if let Some(&last) = parts.last()
                && last != ".."
            {
                parts.pop();
                continue;
            }
            if !clamp_at_root {
                parts.push("..");
            }
            continue;
        }
        parts.push(seg);
    }
    parts
}

/// Lexically collapses `.` and `..` components on an absolute path without touching the
/// filesystem, ensuring the ancestor walk in [`normalize_windows_state_dir_for_pipe`] never
/// terminates early on a trailing `..` (where `Path::file_name()` returns `None`) even for
/// verbatim `\\?\` paths (`I-172`).
#[cfg_attr(not(windows), allow(dead_code))]
fn lexically_clean_path(path: &Path) -> std::path::PathBuf {
    use std::path::{Component, PathBuf};

    let mut prefix: Option<std::ffi::OsString> = None;
    let mut has_root = false;
    let mut parts: Vec<std::ffi::OsString> = Vec::new();

    for comp in path.components() {
        match comp {
            Component::Prefix(p) => {
                prefix = Some(p.as_os_str().to_os_string());
            }
            Component::RootDir => {
                has_root = true;
            }
            Component::CurDir => {}
            Component::Normal(seg) => {
                parts.push(seg.to_os_string());
            }
            Component::ParentDir => {
                if let Some(last) = parts.last()
                    && last != ".."
                {
                    parts.pop();
                } else if !has_root && prefix.is_none() {
                    parts.push(std::ffi::OsString::from(".."));
                }
            }
        }
    }

    let mut out = PathBuf::new();
    if let Some(p) = prefix {
        out.push(p);
    }
    if has_root {
        out.push(std::path::MAIN_SEPARATOR_STR);
    }
    for seg in parts {
        out.push(seg);
    }
    out
}

/// Normalizes `state_dir` for deterministic Windows named-pipe derivation without ever creating
/// directories on disk.
///
/// On Windows, relative paths are resolved against `std::env::current_dir()` via
/// `std::path::absolute` and lexically cleaned (collapsing `.`/`..` before walking ancestors so
/// non-existent tails ending in `..` never skip ancestor canonicalization), the longest existing
/// ancestor is canonicalized via `std::fs::canonicalize` (resolving 8.3 short names, symlinks,
/// and disk casing) while preserving any non-existent tail components read-only, and verbatim
/// prefixes (`\\?\`) are stripped and lowercased consistently.
///
/// On non-Windows targets, applies the pure-Rust Windows string normalizer directly so unit
/// tests remain deterministic across platforms.
pub fn normalize_windows_state_dir_for_pipe(state_dir: &Path) -> String {
    #[cfg(windows)]
    {
        let abs = std::path::absolute(state_dir).unwrap_or_else(|_| {
            if state_dir.is_absolute() {
                state_dir.to_path_buf()
            } else if let Ok(cwd) = std::env::current_dir() {
                cwd.join(state_dir)
            } else {
                state_dir.to_path_buf()
            }
        });
        let cleaned = lexically_clean_path(&abs);

        // Walk up to the longest existing ancestor and canonicalize only that existing portion,
        // never creating any absent directory. Because `cleaned` contains zero `.`/`..`
        // components, `cur.file_name()` never bails early before reaching the path root.
        let mut cur = cleaned.as_path();
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        let resolved = loop {
            if let Ok(canon) = std::fs::canonicalize(cur) {
                let mut combined = canon;
                for seg in tail.iter().rev() {
                    combined.push(seg);
                }
                break combined;
            }
            match (cur.parent(), cur.file_name()) {
                (Some(parent), Some(name)) => {
                    tail.push(name.to_os_string());
                    cur = parent;
                }
                _ => break cleaned,
            }
        };
        normalize_windows_state_dir_str(&resolved.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        normalize_windows_state_dir_str(&state_dir.to_string_lossy())
    }
}

/// Deterministically derives a local Windows named pipe path from `(role, user_sid,
/// normalized_state_dir)` using length-prefixed, domain-separated BLAKE3 truncated to 16 bytes
/// (32 lowercase hex characters): `\\.\pipe\hogman-{role}-{32-hex}`.
pub fn derive_windows_pipe_name(
    role: WindowsPipeRole,
    user_sid: &str,
    normalized_state_dir: &str,
) -> Result<String, WinProcError> {
    validate_sid_string(user_sid)?;
    if normalized_state_dir.is_empty() {
        return Err(WinProcError::InvalidPath(
            "normalized_state_dir must not be empty".to_owned(),
        ));
    }
    if normalized_state_dir.as_bytes().contains(&0) {
        return Err(WinProcError::InvalidPath(
            "normalized_state_dir must not contain NUL bytes".to_owned(),
        ));
    }

    let role_tag = role.tag();
    let mut hasher = blake3::Hasher::new();
    hasher.update(WIN_PIPE_NAME_DOMAIN_PREFIX);
    hasher.update(&(role_tag.len() as u32).to_be_bytes());
    hasher.update(role_tag.as_bytes());
    hasher.update(&(user_sid.len() as u32).to_be_bytes());
    hasher.update(user_sid.as_bytes());
    hasher.update(&(normalized_state_dir.len() as u32).to_be_bytes());
    hasher.update(normalized_state_dir.as_bytes());
    let digest = hasher.finalize();

    let suffix = hex::encode(&digest.as_bytes()[..16]);
    let pipe_name = format!(r"\\.\pipe\hogman-{role_tag}-{suffix}");
    validate_windows_pipe_name(&pipe_name)?;
    Ok(pipe_name)
}

/// Builds a protected owner-only SDDL string for a Windows named pipe granting `GA`
/// (`GENERIC_ALL`) strictly to `user_sid`, `NT AUTHORITY\SYSTEM` (`S-1-5-18`), and
/// `BUILTIN\Administrators` (`S-1-5-32-544`), deduplicating when `user_sid` is already one of
/// those built-in SIDs.
///
/// Emits `D:P(A;;GA;;;{user_sid})(A;;GA;;;S-1-5-18)(A;;GA;;;S-1-5-32-544)` with zero `WD`,
/// `AU`, `BU`, `AN`, or AppContainer (`S-1-15-2-1`) grants.
pub fn build_owner_only_pipe_sddl(user_sid: &str) -> Result<String, WinProcError> {
    validate_sid_string(user_sid)?;

    let mut trustees: Vec<&str> = Vec::with_capacity(3);
    trustees.push(user_sid);
    for builtin in [SYSTEM_SID, BUILTIN_ADMINS_SID] {
        if !trustees.contains(&builtin) {
            trustees.push(builtin);
        }
    }

    let mut sddl = String::from("D:P");
    for trustee in trustees {
        sddl.push_str("(A;;GA;;;");
        sddl.push_str(trustee);
        sddl.push(')');
    }
    Ok(sddl)
}

fn is_allowed_pipe_trustee(sid: &str, current_user_sid: &str) -> bool {
    sid.eq_ignore_ascii_case(current_user_sid)
        || (sid.eq_ignore_ascii_case("LA") && current_user_sid.ends_with("-500"))
        || sid.eq_ignore_ascii_case("SY")
        || sid.eq_ignore_ascii_case(SYSTEM_SID)
        || sid.eq_ignore_ascii_case("BA")
        || sid.eq_ignore_ascii_case(BUILTIN_ADMINS_SID)
}

struct ParsedPipeSddl<'a> {
    owner: Option<&'a str>,
    dacl: Option<&'a str>,
}

fn parse_sddl_sections(sddl: &str) -> Result<ParsedPipeSddl<'_>, WinProcError> {
    if sddl.is_empty() || sddl.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(WinProcError::InsecurePipeSecurity(
            "Windows pipe SDDL must be non-empty without control characters".to_owned(),
        ));
    }
    let bytes = sddl.as_bytes();
    let mut sections: Vec<(u8, usize, usize)> = Vec::new();
    let mut depth: usize = 0;
    let mut i = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                if depth == 0 {
                    return Err(WinProcError::InsecurePipeSecurity(
                        "malformed Windows pipe SDDL: unmatched ')'".to_owned(),
                    ));
                }
                depth -= 1;
                i += 1;
            }
            tag @ (b'O' | b'G' | b'D' | b'S')
                if depth == 0 && i + 1 < bytes.len() && bytes[i + 1] == b':' =>
            {
                if let Some(last) = sections.last_mut() {
                    last.2 = i;
                } else if i != 0 {
                    return Err(WinProcError::InsecurePipeSecurity(
                        "malformed Windows pipe SDDL: unexpected prefix before section header"
                            .to_owned(),
                    ));
                }
                sections.push((tag, i + 2, bytes.len()));
                i += 2;
            }
            _ => {
                if sections.is_empty() {
                    return Err(WinProcError::InsecurePipeSecurity(
                        "malformed Windows pipe SDDL: expected section header (O:/G:/D:/S:)"
                            .to_owned(),
                    ));
                }
                i += 1;
            }
        }
    }
    if depth != 0 {
        return Err(WinProcError::InsecurePipeSecurity(
            "malformed Windows pipe SDDL: unclosed '('".to_owned(),
        ));
    }

    let mut owner: Option<&str> = None;
    let mut group_seen = false;
    let mut dacl: Option<&str> = None;
    let mut sacl_seen = false;

    for (tag, start, end) in sections {
        let val = &sddl[start..end];
        match tag {
            b'O' => {
                if owner.replace(val).is_some() {
                    return Err(WinProcError::InsecurePipeSecurity(
                        "malformed Windows pipe SDDL: duplicate O: section".to_owned(),
                    ));
                }
            }
            b'G' => {
                if group_seen {
                    return Err(WinProcError::InsecurePipeSecurity(
                        "malformed Windows pipe SDDL: duplicate G: section".to_owned(),
                    ));
                }
                group_seen = true;
            }
            b'D' => {
                if dacl.replace(val).is_some() {
                    return Err(WinProcError::InsecurePipeSecurity(
                        "malformed Windows pipe SDDL: duplicate D: section".to_owned(),
                    ));
                }
            }
            b'S' => {
                if sacl_seen {
                    return Err(WinProcError::InsecurePipeSecurity(
                        "malformed Windows pipe SDDL: duplicate S: section".to_owned(),
                    ));
                }
                sacl_seen = true;
            }
            _ => unreachable!(),
        }
    }

    Ok(ParsedPipeSddl { owner, dacl })
}

fn parse_dacl_flags_and_aces(dacl: &str) -> Result<(&str, Vec<&str>), WinProcError> {
    let first_paren = dacl.as_bytes().iter().position(|&b| b == b'(');
    let (flags, rest) = match first_paren {
        Some(pos) => (&dacl[..pos], &dacl[pos..]),
        None => (dacl, ""),
    };

    let mut aces = Vec::new();
    let rbytes = rest.as_bytes();
    let mut i = 0usize;
    while i < rbytes.len() {
        if rbytes[i] != b'(' {
            return Err(WinProcError::InsecurePipeSecurity(
                "malformed Windows pipe DACL: unexpected character outside ACE parentheses"
                    .to_owned(),
            ));
        }
        let mut depth = 0usize;
        let start = i + 1;
        let mut end = None;
        while i < rbytes.len() {
            match rbytes[i] {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(i);
                        i += 1;
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        let Some(end_idx) = end else {
            return Err(WinProcError::InsecurePipeSecurity(
                "malformed Windows pipe DACL: unclosed ACE".to_owned(),
            ));
        };
        aces.push(&rest[start..end_idx]);
    }
    Ok((flags, aces))
}

/// Parses MS-DTYP §2.5.1 DACL control flags (`P`, `AR`, `AI`) and verifies the DACL is protected
/// (`SE_DACL_PROTECTED`, `P` flag present) and does not carry `NO_DACL` / `NO_ACCESS_CONTROL` or
/// unrecognized tokens.
fn dacl_flags_are_protected(flags: &str) -> Result<(), WinProcError> {
    let upper = flags.trim().to_ascii_uppercase();
    if upper.contains("NO_DACL") || upper.contains("NO_ACCESS_CONTROL") {
        return Err(WinProcError::NullDacl);
    }
    let mut rest = upper.as_str();
    let mut has_protected = false;
    while !rest.is_empty() {
        if let Some(next) = rest.strip_prefix("AI") {
            rest = next;
        } else if let Some(next) = rest.strip_prefix("AR") {
            rest = next;
        } else if let Some(next) = rest.strip_prefix('P') {
            has_protected = true;
            rest = next;
        } else {
            return Err(WinProcError::InsecurePipeSecurity(format!(
                "refusing Windows pipe DACL with unrecognized control flags '{flags}'"
            )));
        }
    }
    if !has_protected {
        return Err(WinProcError::InsecurePipeSecurity(format!(
            "refusing unprotected Windows pipe DACL (missing D:P flag, got '{flags}')"
        )));
    }
    Ok(())
}

/// Strictly verifies a Windows named-pipe SDDL string (obtained from `GetSecurityInfo` with
/// `OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION`):
/// - Owner (`O:`) MUST be present and strictly in `{current_user_sid (or LA if -500),
///   NT AUTHORITY\SYSTEM (SY / S-1-5-18), BUILTIN\Administrators (BA / S-1-5-32-544)}`.
/// - DACL (`D:`) MUST be present, protected (`P` flag), not `NO_DACL`, and contain at least one
///   ACE.
/// - Every Allow ACE (`A`, `OA`, `XA`, `ZA`) MUST have trustee strictly in
///   `{current_user_sid (or LA if -500), SY / S-1-5-18, BA / S-1-5-32-544}` — rejecting `WD`,
///   `AU`, `BU`, `AN`, `AC`, `S-1-15-2-1` (AppContainer), `TI`, `CO`, or any foreign SID even for
///   read-only rights.
pub fn verify_private_pipe_sddl(sddl: &str, current_user_sid: &str) -> Result<(), WinProcError> {
    validate_sid_string(current_user_sid)?;
    let parsed = parse_sddl_sections(sddl.trim())?;

    let Some(owner) = parsed.owner.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(WinProcError::InsecurePipeSecurity(
            "refusing Windows pipe with missing owner SID (O:)".to_owned(),
        ));
    };
    if !is_allowed_pipe_trustee(owner, current_user_sid) {
        return Err(WinProcError::InsecurePipeSecurity(format!(
            "refusing Windows pipe owned by untrusted SID '{owner}'"
        )));
    }

    let Some(dacl) = parsed.dacl else {
        return Err(WinProcError::NullDacl);
    };
    let (flags, aces) = parse_dacl_flags_and_aces(dacl)?;
    dacl_flags_are_protected(flags)?;
    if aces.is_empty() {
        return Err(WinProcError::NullDacl);
    }

    for ace in aces {
        let fields: Vec<&str> = ace.split(';').collect();
        if fields.len() < 6 {
            return Err(WinProcError::InsecurePipeSecurity(format!(
                "malformed Windows pipe ACE '{ace}' (expected at least 6 fields)"
            )));
        }
        let ace_type = fields[0].trim().to_ascii_uppercase();
        let trustee = fields[5].trim();
        if trustee.is_empty() {
            return Err(WinProcError::InsecurePipeSecurity(format!(
                "malformed Windows pipe ACE '{ace}' with empty trustee"
            )));
        }
        let is_allow = match ace_type.as_str() {
            "A" | "OA" | "XA" | "ZA" => true,
            "D" | "OD" | "XD" | "AU" | "AL" | "OU" | "OL" | "ML" | "RA" | "SP" | "XU" | "TL"
            | "FL" => false,
            other => {
                return Err(WinProcError::InsecurePipeSecurity(format!(
                    "malformed Windows pipe ACE with unrecognized type '{other}'"
                )));
            }
        };
        if is_allow && !is_allowed_pipe_trustee(trustee, current_user_sid) {
            return Err(WinProcError::InsecurePipeSecurity(format!(
                "refusing Windows pipe Allow ACE granting access to untrusted trustee '{trustee}'"
            )));
        }
    }

    Ok(())
}

#[cfg(windows)]
mod windows_pipe_impl {
    use std::ffi::c_void;
    use std::fmt;
    use std::io;
    use std::mem::size_of;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::pin::Pin;
    use std::ptr;
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, PipeMode, ServerOptions,
    };
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_NO_DATA,
        ERROR_PIPE_BUSY, ERROR_SUCCESS, FALSE, GENERIC_READ, GetLastError, HANDLE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW,
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
        SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, IsValidSid,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, OPEN_EXISTING, SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT,
    };
    use windows_sys::Win32::System::Pipes::{
        GetNamedPipeClientProcessId, GetNamedPipeServerProcessId,
    };

    use super::{
        WindowsPipeRole, build_owner_only_pipe_sddl, derive_windows_pipe_name,
        normalize_windows_state_dir_for_pipe, validate_windows_pipe_name, verify_private_pipe_sddl,
    };
    use crate::WinProcError;
    use crate::windows_impl::{
        LocalAllocGuard, OwnedHandle, current_user_sid_string, map_win32_error,
        verify_pid_matches_current_user,
    };

    /// Kernel pipe buffer size for bidirectional control IPC pipes (`64 KiB`).
    const BIDIRECTIONAL_PIPE_BUF_BYTES: u32 = 64 * 1024;

    /// Kernel outbound pipe buffer size for read-only snapshot pipes (`256 KiB`).
    const SNAPSHOT_PIPE_OUT_BUF_BYTES: u32 = 256 * 1024;

    /// Kernel inbound buffer size for server-write-only snapshot pipes (`4 KiB`).
    const SNAPSHOT_PIPE_IN_BUF_BYTES: u32 = 4 * 1024;

    /// Initial retry sleep when a pipe open returns transient `ERROR_PIPE_BUSY`.
    const PIPE_BUSY_INITIAL_BACKOFF: Duration = Duration::from_millis(5);

    /// Upper cap on per-attempt retry sleep during `ERROR_PIPE_BUSY` backoff.
    const PIPE_BUSY_MAX_BACKOFF: Duration = Duration::from_millis(25);

    /// Maximum synchronous wait during `probe_windows_pipe_security` on transient `ERROR_PIPE_BUSY`.
    const PIPE_PROBE_BUSY_TIMEOUT: Duration = Duration::from_millis(250);

    /// Pipe directionality configured on [`WindowsNamedPipeListener`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum WindowsPipeAccess {
        /// Bidirectional byte-stream pipe (e.g. local daemon control `ipc`).
        Bidirectional,
        /// Server-to-client write-only pipe (kernel-enforced read-only `daemon` snapshot pipe).
        ServerWriteOnly,
    }

    /// Derives the default per-`(role, current_user_sid, normalized_state_dir)` local Windows
    /// named pipe path for `state_dir` without creating `state_dir`.
    pub fn default_windows_pipe_name(
        role: WindowsPipeRole,
        state_dir: &Path,
    ) -> Result<String, WinProcError> {
        let sid = current_user_sid_string()?;
        let normalized = normalize_windows_state_dir_for_pipe(state_dir);
        derive_windows_pipe_name(role, sid, &normalized)
    }

    #[allow(unsafe_code)]
    fn build_pipe_security_descriptor(sddl: &str) -> Result<LocalAllocGuard, WinProcError> {
        let mut wide_sddl: Vec<u16> = sddl.encode_utf16().collect();
        wide_sddl.push(0);

        let mut sd_raw: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `wide_sddl` is a valid NUL-terminated UTF-16 SDDL string; Windows allocates a
        // self-relative security descriptor via `LocalAlloc` into `sd_raw`.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd_raw,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(WinProcError::Win32Error {
                call: "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                code,
            });
        }
        let sd_guard = LocalAllocGuard::new(sd_raw).ok_or(WinProcError::Win32Error {
            call: "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            code: 0,
        })?;

        let mut dacl_present = FALSE;
        let mut dacl_ptr: *mut ACL = ptr::null_mut();
        let mut dacl_defaulted = FALSE;
        // SAFETY: `sd_guard.as_ptr()` is a valid security descriptor owned by `sd_guard`.
        let got_dacl = unsafe {
            GetSecurityDescriptorDacl(
                sd_guard.as_ptr(),
                &mut dacl_present,
                &mut dacl_ptr,
                &mut dacl_defaulted,
            )
        };
        if got_dacl == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(WinProcError::Win32Error {
                call: "GetSecurityDescriptorDacl",
                code,
            });
        }
        if dacl_present == 0 || dacl_ptr.is_null() {
            return Err(WinProcError::NullDacl);
        }

        Ok(sd_guard)
    }

    #[allow(unsafe_code)]
    fn create_pipe_instance(
        pipe_name: &str,
        sddl: &str,
        access: WindowsPipeAccess,
        first_instance: bool,
    ) -> Result<NamedPipeServer, WinProcError> {
        let sd_guard = build_pipe_security_descriptor(sddl)?;
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd_guard.as_ptr(),
            bInheritHandle: FALSE,
        };

        let (inbound, in_buf, out_buf) = match access {
            WindowsPipeAccess::Bidirectional => (
                true,
                BIDIRECTIONAL_PIPE_BUF_BYTES,
                BIDIRECTIONAL_PIPE_BUF_BYTES,
            ),
            WindowsPipeAccess::ServerWriteOnly => (
                false,
                SNAPSHOT_PIPE_IN_BUF_BYTES,
                SNAPSHOT_PIPE_OUT_BUF_BYTES,
            ),
        };

        let mut opts = ServerOptions::new();
        opts.pipe_mode(PipeMode::Byte)
            .first_pipe_instance(first_instance)
            .reject_remote_clients(true)
            .access_inbound(inbound)
            .access_outbound(true)
            .in_buffer_size(in_buf)
            .out_buffer_size(out_buf);

        // SAFETY: `sa` is initialized with `size_of::<SECURITY_ATTRIBUTES>()`, `bInheritHandle =
        // FALSE`, and a valid non-null protected `SECURITY_DESCRIPTOR` backed by `sd_guard`, which
        // stays alive for the entire `CreateNamedPipeW` call.
        let res = unsafe {
            opts.create_with_security_attributes_raw(
                pipe_name,
                (&mut sa as *mut SECURITY_ATTRIBUTES).cast::<c_void>(),
            )
        };
        drop(sd_guard);

        res.map_err(|err| match err.raw_os_error().map(|c| c as u32) {
            Some(code)
                if first_instance && (code == ERROR_ACCESS_DENIED || code == ERROR_PIPE_BUSY) =>
            {
                WinProcError::PipeAlreadyHeld {
                    pipe_name: pipe_name.to_owned(),
                }
            }
            Some(code) => map_win32_error("CreateNamedPipeW", code, None),
            None => WinProcError::Win32Error {
                call: "CreateNamedPipeW",
                code: 0,
            },
        })
    }

    #[allow(unsafe_code)]
    fn verify_pipe_handle_security(handle: HANDLE) -> Result<(), WinProcError> {
        let sec_info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let mut owner_psid: PSID = ptr::null_mut();
        let mut dacl_ptr: *mut ACL = ptr::null_mut();
        let mut sd_raw: PSECURITY_DESCRIPTOR = ptr::null_mut();

        // SAFETY: `handle` is an open named-pipe kernel handle with `GENERIC_READ` (which
        // includes `READ_CONTROL`); `GetSecurityInfo` writes a `LocalAlloc` security descriptor
        // into `sd_raw`, with `owner_psid` and `dacl_ptr` borrowing interior pointers from it.
        let rc = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                sec_info,
                &mut owner_psid,
                ptr::null_mut(),
                &mut dacl_ptr,
                ptr::null_mut(),
                &mut sd_raw,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(map_win32_error(
                "GetSecurityInfo(SE_KERNEL_OBJECT)",
                rc,
                None,
            ));
        }
        let sd_guard = LocalAllocGuard::new(sd_raw).ok_or(WinProcError::Win32Error {
            call: "GetSecurityInfo(SE_KERNEL_OBJECT)",
            code: 0,
        })?;

        // SAFETY: `owner_psid` borrows from live `sd_guard`.
        if owner_psid.is_null() || unsafe { IsValidSid(owner_psid) } == 0 {
            return Err(WinProcError::InsecurePipeSecurity(
                "Windows pipe kernel object has missing or invalid owner SID".to_owned(),
            ));
        }
        if dacl_ptr.is_null() {
            return Err(WinProcError::NullDacl);
        }

        let mut sddl_ptr: *mut u16 = ptr::null_mut();
        let mut sddl_len: u32 = 0;
        // SAFETY: `sd_guard.as_ptr()` is a valid security descriptor from `GetSecurityInfo`;
        // Windows allocates a NUL-terminated UTF-16 SDDL string via `LocalAlloc` into `sddl_ptr`.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd_guard.as_ptr(),
                SDDL_REVISION_1,
                sec_info,
                &mut sddl_ptr,
                &mut sddl_len,
            )
        };
        if ok == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(WinProcError::Win32Error {
                call: "ConvertSecurityDescriptorToStringSecurityDescriptorW(pipe)",
                code,
            });
        }
        let sddl_guard =
            LocalAllocGuard::new(sddl_ptr.cast::<c_void>()).ok_or(WinProcError::Win32Error {
                call: "ConvertSecurityDescriptorToStringSecurityDescriptorW(pipe)",
                code: 0,
            })?;

        // SAFETY: `sddl_guard.as_ptr()` points to at least `sddl_len` initialized UTF-16 units.
        let units = unsafe {
            std::slice::from_raw_parts(sddl_guard.as_ptr().cast::<u16>(), sddl_len as usize)
        };
        let trimmed = units.split(|&c| c == 0).next().unwrap_or(&[]);
        let sddl = String::from_utf16(trimmed).map_err(|_| WinProcError::Win32Error {
            call: "ConvertSecurityDescriptorToStringSecurityDescriptorW(pipe,utf16)",
            code: 0,
        })?;
        drop(sddl_guard);
        drop(sd_guard);

        let current_sid = current_user_sid_string()?;
        verify_private_pipe_sddl(&sddl, current_sid)
    }

    #[allow(unsafe_code)]
    fn verify_pipe_server_pid(handle: HANDLE) -> Result<u32, WinProcError> {
        let mut server_pid: u32 = 0;
        // SAFETY: `handle` is an open connected client handle to a local Windows named pipe and
        // `&mut server_pid` is a valid writable `u32`.
        let ok = unsafe { GetNamedPipeServerProcessId(handle, &mut server_pid) };
        if ok == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(map_win32_error("GetNamedPipeServerProcessId", code, None));
        }
        verify_pid_matches_current_user(server_pid)?;
        Ok(server_pid)
    }

    #[allow(unsafe_code)]
    fn verify_pipe_client_pid(handle: HANDLE) -> Result<u32, WinProcError> {
        let mut client_pid: u32 = 0;
        // SAFETY: `handle` is an open connected server handle to a local Windows named pipe and
        // `&mut client_pid` is a valid writable `u32`.
        let ok = unsafe { GetNamedPipeClientProcessId(handle, &mut client_pid) };
        if ok == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(map_win32_error("GetNamedPipeClientProcessId", code, None));
        }
        verify_pid_matches_current_user(client_pid)?;
        Ok(client_pid)
    }

    /// Authenticated server-side Windows named-pipe listener enforcing:
    /// - `FILE_FLAG_FIRST_PIPE_INSTANCE` on initial bind (anti-squatting)
    /// - `PIPE_REJECT_REMOTE_CLIENTS` on every instance
    /// - Protected owner-only DACL (`D:P(A;;GA;;;{user_sid})(A;;GA;;;S-1-5-18)(A;;GA;;;S-1-5-32-544)`)
    /// - Zero-gap instance rotation before returning from [`Self::accept`]
    /// - Per-connection peer verification (`GetNamedPipeClientProcessId` -> same SID, non-AppContainer, Medium+ IL)
    pub struct WindowsNamedPipeListener {
        pipe_name: String,
        sddl: String,
        access: WindowsPipeAccess,
        next_server: NamedPipeServer,
    }

    impl fmt::Debug for WindowsNamedPipeListener {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("WindowsNamedPipeListener")
                .field("pipe_name", &self.pipe_name)
                .field("access", &self.access)
                .finish()
        }
    }

    impl WindowsNamedPipeListener {
        /// Binds a bidirectional authenticated local Windows named pipe at `pipe_name`.
        pub fn bind(pipe_name: &str) -> Result<Self, WinProcError> {
            Self::bind_with_access(pipe_name, WindowsPipeAccess::Bidirectional)
        }

        /// Binds a server-write-only authenticated local Windows named pipe at `pipe_name`
        /// (kernel-enforced read-only for clients, e.g. daemon snapshot transport).
        pub fn bind_server_write_only(pipe_name: &str) -> Result<Self, WinProcError> {
            Self::bind_with_access(pipe_name, WindowsPipeAccess::ServerWriteOnly)
        }

        /// Binds an authenticated local Windows named pipe with explicit [`WindowsPipeAccess`].
        pub fn bind_with_access(
            pipe_name: &str,
            access: WindowsPipeAccess,
        ) -> Result<Self, WinProcError> {
            validate_windows_pipe_name(pipe_name)?;
            let current_sid = current_user_sid_string()?;
            let sddl = build_owner_only_pipe_sddl(current_sid)?;
            let next_server = create_pipe_instance(pipe_name, &sddl, access, true)?;
            Ok(Self {
                pipe_name: pipe_name.to_owned(),
                sddl,
                access,
                next_server,
            })
        }

        /// Returns the bound local pipe name (`\\.\pipe\...`).
        pub fn pipe_name(&self) -> &str {
            &self.pipe_name
        }

        /// Accepts the next authenticated same-user peer connection.
        ///
        /// Immediately creates the replacement listening instance BEFORE verifying or returning
        /// the accepted connection so there is zero accept gap. Connections failing peer-SID,
        /// AppContainer, or Medium-IL verification (or probes that disconnect before handshake)
        /// are dropped immediately and accepting continues cleanly.
        ///
        /// Cancellation-safe inside `tokio::select!`.
        pub async fn accept(&mut self) -> Result<AuthenticatedNamedPipeServer, WinProcError> {
            loop {
                match self.next_server.connect().await {
                    Ok(()) => {}
                    Err(err) => {
                        let code = err.raw_os_error().map(|c| c as u32).unwrap_or(0);
                        // A client (such as a fast liveness probe) may connect and close before
                        // `ConnectNamedPipe` completes; rotate cleanly and keep listening.
                        if code == ERROR_NO_DATA || code == ERROR_BROKEN_PIPE {
                            let replacement = create_pipe_instance(
                                &self.pipe_name,
                                &self.sddl,
                                self.access,
                                false,
                            )?;
                            let _ = std::mem::replace(&mut self.next_server, replacement);
                            continue;
                        }
                        return Err(map_win32_error("ConnectNamedPipe", code, None));
                    }
                }

                // Zero-gap rotation: create the next listening instance immediately BEFORE
                // inspecting or returning the connected peer.
                let replacement =
                    create_pipe_instance(&self.pipe_name, &self.sddl, self.access, false)?;
                let connected = std::mem::replace(&mut self.next_server, replacement);

                let handle = connected.as_raw_handle() as HANDLE;
                match verify_pipe_client_pid(handle) {
                    Ok(peer_pid) => {
                        return Ok(AuthenticatedNamedPipeServer {
                            inner: connected,
                            peer_pid,
                        });
                    }
                    Err(_) => {
                        // Drop unverified / untrusted peer immediately without reading or writing.
                        drop(connected);
                    }
                }
            }
        }
    }

    /// Server-side connected Windows named-pipe stream verified to belong to the exact same
    /// Windows user SID outside an AppContainer at Medium+ integrity.
    pub struct AuthenticatedNamedPipeServer {
        inner: NamedPipeServer,
        peer_pid: u32,
    }

    impl AuthenticatedNamedPipeServer {
        /// Returns the verified OS process ID of the connected client peer.
        pub fn peer_pid(&self) -> u32 {
            self.peer_pid
        }
    }

    impl fmt::Debug for AuthenticatedNamedPipeServer {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("AuthenticatedNamedPipeServer")
                .field("peer_pid", &self.peer_pid)
                .finish()
        }
    }

    impl AsyncRead for AuthenticatedNamedPipeServer {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for AuthenticatedNamedPipeServer {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// Client-side connected Windows named-pipe stream opened with
    /// `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` and verified against both
    /// `GetSecurityInfo(SE_KERNEL_OBJECT)` (owner + protected private DACL) and
    /// `GetNamedPipeServerProcessId` (same SID, non-AppContainer, Medium+ IL) BEFORE returning.
    pub struct AuthenticatedNamedPipeClient {
        inner: NamedPipeClient,
        server_pid: u32,
    }

    impl AuthenticatedNamedPipeClient {
        /// Connects to a bidirectional local Windows named pipe at `pipe_name`, retrying
        /// transient `ERROR_PIPE_BUSY` up to `timeout`, and performs double server security
        /// verification before returning.
        pub async fn connect(pipe_name: &str, timeout: Duration) -> Result<Self, WinProcError> {
            Self::connect_with_mode(pipe_name, true, timeout).await
        }

        /// Connects read-only (`GENERIC_READ`, no write access) to a local Windows named pipe
        /// (e.g. daemon snapshot pipe), retrying transient `ERROR_PIPE_BUSY` up to `timeout`,
        /// and performs double server security verification before returning.
        pub async fn connect_readonly(
            pipe_name: &str,
            timeout: Duration,
        ) -> Result<Self, WinProcError> {
            Self::connect_with_mode(pipe_name, false, timeout).await
        }

        async fn connect_with_mode(
            pipe_name: &str,
            write: bool,
            timeout: Duration,
        ) -> Result<Self, WinProcError> {
            validate_windows_pipe_name(pipe_name)?;

            let deadline = tokio::time::Instant::now() + timeout;
            let mut backoff = PIPE_BUSY_INITIAL_BACKOFF;

            let client = loop {
                let mut opts = ClientOptions::new();
                opts.read(true)
                    .write(write)
                    .pipe_mode(PipeMode::Byte)
                    .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS);

                match opts.open(pipe_name) {
                    Ok(client) => break client,
                    Err(err) => match err.raw_os_error().map(|c| c as u32) {
                        Some(code) if code == ERROR_PIPE_BUSY => {
                            let now = tokio::time::Instant::now();
                            if now >= deadline {
                                return Err(WinProcError::PipeConnectTimeout {
                                    pipe_name: pipe_name.to_owned(),
                                });
                            }
                            let sleep_for = backoff.min(deadline - now);
                            tokio::time::sleep(sleep_for).await;
                            backoff = (backoff * 2).min(PIPE_BUSY_MAX_BACKOFF);
                        }
                        Some(code) if code == ERROR_FILE_NOT_FOUND => {
                            return Err(WinProcError::PipeNotFound {
                                pipe_name: pipe_name.to_owned(),
                            });
                        }
                        Some(code) => {
                            return Err(map_win32_error("CreateFileW(named_pipe)", code, None));
                        }
                        None => {
                            return Err(WinProcError::Win32Error {
                                call: "CreateFileW(named_pipe)",
                                code: 0,
                            });
                        }
                    },
                }
            };

            let handle = client.as_raw_handle() as HANDLE;
            // Check A: kernel object owner + protected private DACL.
            verify_pipe_handle_security(handle)?;
            // Check B: server process token SID + non-AppContainer + Medium+ IL.
            let server_pid = verify_pipe_server_pid(handle)?;

            Ok(Self {
                inner: client,
                server_pid,
            })
        }

        /// Returns the verified OS process ID of the connected named-pipe server.
        pub fn server_pid(&self) -> u32 {
            self.server_pid
        }
    }

    impl fmt::Debug for AuthenticatedNamedPipeClient {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("AuthenticatedNamedPipeClient")
                .field("server_pid", &self.server_pid)
                .finish()
        }
    }

    impl AsyncRead for AuthenticatedNamedPipeClient {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for AuthenticatedNamedPipeClient {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// Synchronous security probe for a local Windows named pipe (`\\.\pipe\<single-segment>`):
    /// - Returns `Ok(false)` if no pipe exists (`ERROR_FILE_NOT_FOUND`).
    /// - Opens read-only with `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` (retrying transient
    ///   `ERROR_PIPE_BUSY` up to `250 ms`), runs **both** `GetSecurityInfo(SE_KERNEL_OBJECT)`
    ///   owner/DACL verification AND `GetNamedPipeServerProcessId` token verification, closes the
    ///   handle immediately, and returns `Ok(true)` only when both checks pass.
    /// - Returns `Err(...)` fail-closed if the pipe exists with an untrusted owner/DACL/server
    ///   PID, denies access (`ERROR_ACCESS_DENIED`), or remains `ERROR_PIPE_BUSY` past the probe
    ///   budget without allowing security inspection.
    #[allow(unsafe_code)]
    pub fn probe_windows_pipe_security(pipe_name: &str) -> Result<bool, WinProcError> {
        validate_windows_pipe_name(pipe_name)?;

        let mut wide: Vec<u16> = pipe_name.encode_utf16().collect();
        wide.push(0);

        let deadline = Instant::now() + PIPE_PROBE_BUSY_TIMEOUT;
        let mut backoff = PIPE_BUSY_INITIAL_BACKOFF;

        let handle = loop {
            // SAFETY: `wide` is a NUL-terminated UTF-16 local pipe name validated above;
            // `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` prevents server token impersonation.
            let raw = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
                    ptr::null_mut(),
                )
            };
            if let Some(owned) = OwnedHandle::new(raw) {
                break owned;
            }
            // SAFETY: `GetLastError` reads thread-local Win32 error state immediately after failure.
            let code = unsafe { GetLastError() };
            if code == ERROR_FILE_NOT_FOUND {
                return Ok(false);
            }
            if code == ERROR_PIPE_BUSY {
                let now = Instant::now();
                if now >= deadline {
                    return Err(WinProcError::PipeConnectTimeout {
                        pipe_name: pipe_name.to_owned(),
                    });
                }
                let sleep_for = backoff.min(deadline - now);
                std::thread::sleep(sleep_for);
                backoff = (backoff * 2).min(PIPE_BUSY_MAX_BACKOFF);
                continue;
            }
            return Err(map_win32_error("CreateFileW(probe_named_pipe)", code, None));
        };

        verify_pipe_handle_security(handle.as_raw())?;
        let _server_pid = verify_pipe_server_pid(handle.as_raw())?;
        drop(handle);
        Ok(true)
    }

    #[cfg(test)]
    mod tests {
        use std::process::{Command, Stdio};
        use std::sync::atomic::{AtomicU64, Ordering};

        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        use super::*;

        static PIPE_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

        fn unique_test_pipe_name(tag: &str) -> String {
            let seq = PIPE_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let state_dir = format!(
                r"C:\ProgramData\hogman-test\{tag}-{}-{seq}-{ts}",
                std::process::id()
            );
            let sid = current_user_sid_string().expect("current user SID");
            derive_windows_pipe_name(WindowsPipeRole::LocalIpc, sid, &state_dir)
                .expect("derive test pipe name")
        }

        #[tokio::test]
        async fn live_named_pipe_bidirectional_roundtrip_rotation_and_probe() {
            let pipe_name = unique_test_pipe_name("bidir");
            assert!(!probe_windows_pipe_security(&pipe_name).expect("probe absent"));

            let mut listener = WindowsNamedPipeListener::bind(&pipe_name).expect("bind bidir pipe");
            let server_task = tokio::spawn(async move {
                // Accept two sequential clients to prove zero-gap instance rotation.
                for expected in [b"hello-1".as_slice(), b"hello-2".as_slice()] {
                    let mut srv = listener.accept().await.expect("accept client");
                    assert_eq!(srv.peer_pid(), std::process::id());
                    let mut buf = vec![0u8; expected.len()];
                    srv.read_exact(&mut buf).await.expect("read client msg");
                    assert_eq!(buf.as_slice(), expected);
                    srv.write_all(b"pong").await.expect("write pong");
                    srv.flush().await.expect("flush pong");
                }
            });

            for msg in [b"hello-1".as_slice(), b"hello-2".as_slice()] {
                let mut client =
                    AuthenticatedNamedPipeClient::connect(&pipe_name, Duration::from_secs(2))
                        .await
                        .expect("connect authenticated client");
                assert_eq!(client.server_pid(), std::process::id());
                client.write_all(msg).await.expect("write msg");
                client.flush().await.expect("flush msg");
                let mut reply = [0u8; 4];
                client.read_exact(&mut reply).await.expect("read pong");
                assert_eq!(&reply, b"pong");
            }

            server_task.await.expect("server task join");
        }

        #[tokio::test]
        async fn live_named_pipe_probe_returns_true_on_live_listener() {
            let pipe_name = unique_test_pipe_name("probe-live");
            let mut listener = WindowsNamedPipeListener::bind(&pipe_name).expect("bind pipe");

            let accept_task = tokio::spawn(async move {
                // First two connections are probes (connect & close); third is real client.
                loop {
                    let mut srv = listener.accept().await.expect("accept");
                    let mut b = [0u8; 4];
                    if srv.read_exact(&mut b).await.is_ok() && &b == b"done" {
                        let _ = srv.write_all(b"ok").await;
                        let _ = srv.flush().await;
                        break;
                    }
                }
            });

            // Run synchronous probes off the current-thread Tokio worker so `accept_task`
            // rotates instances concurrently (matching separate-process CLI probes).
            let p1 = pipe_name.clone();
            assert!(
                tokio::task::spawn_blocking(move || probe_windows_pipe_security(&p1))
                    .await
                    .expect("probe #1 join")
                    .expect("probe #1")
            );
            let p2 = pipe_name.clone();
            assert!(
                tokio::task::spawn_blocking(move || probe_windows_pipe_security(&p2))
                    .await
                    .expect("probe #2 join")
                    .expect("probe #2")
            );

            let mut client =
                AuthenticatedNamedPipeClient::connect(&pipe_name, Duration::from_secs(2))
                    .await
                    .expect("connect after probes");
            client.write_all(b"done").await.expect("write done");
            client.flush().await.expect("flush done");
            let mut resp = [0u8; 2];
            client.read_exact(&mut resp).await.expect("read ok");
            assert_eq!(&resp, b"ok");

            accept_task.await.expect("accept task join");
        }

        #[test]
        fn live_named_pipe_probe_fails_closed_when_unrotated_pipe_stays_busy() {
            let pipe_name = unique_test_pipe_name("probe-busy");
            let sid = current_user_sid_string().expect("current user SID");
            let sddl = build_owner_only_pipe_sddl(sid).expect("pipe sddl");

            // Create a single instance and connect to it without rotating, leaving the pipe busy.
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("rt");
            rt.block_on(async move {
                let _single =
                    create_pipe_instance(&pipe_name, &sddl, WindowsPipeAccess::Bidirectional, true)
                        .expect("single pipe instance");
                let _held_client =
                    AuthenticatedNamedPipeClient::connect(&pipe_name, Duration::from_secs(1))
                        .await
                        .expect("consume single instance");

                // Now the pipe has zero listening instances -> ERROR_PIPE_BUSY -> must fail closed!
                let err = probe_windows_pipe_security(&pipe_name)
                    .expect_err("unverifiable permanently busy pipe must fail closed");
                assert_eq!(
                    err,
                    WinProcError::PipeConnectTimeout {
                        pipe_name: pipe_name.clone()
                    }
                );
            });
        }

        #[tokio::test]
        async fn live_named_pipe_server_write_only_snapshot_and_write_client_rejection() {
            let pipe_name = unique_test_pipe_name("readonly-snap");
            let mut listener = WindowsNamedPipeListener::bind_server_write_only(&pipe_name)
                .expect("bind server-write-only pipe");

            // Attempting to open a server-write-only pipe with write access MUST fail closed!
            let write_err =
                AuthenticatedNamedPipeClient::connect(&pipe_name, Duration::from_millis(500))
                    .await
                    .expect_err("write client must be rejected on server-write-only pipe");
            assert!(
                matches!(write_err, WinProcError::AccessDenied { .. }),
                "expected AccessDenied for write client on read-only pipe, got: {write_err:?}"
            );

            let payload = br#"{"active_pens":2,"status":"ok"}"#.to_vec();
            let payload_clone = payload.clone();
            let server_task = tokio::spawn(async move {
                let mut srv = listener.accept().await.expect("accept readonly client");
                srv.write_all(&payload_clone).await.expect("write snapshot");
                srv.flush().await.expect("flush snapshot");
                // Drop immediately without disconnect() so client drains buffered bytes cleanly.
                drop(srv);
            });

            let mut client =
                AuthenticatedNamedPipeClient::connect_readonly(&pipe_name, Duration::from_secs(2))
                    .await
                    .expect("connect readonly client");
            assert_eq!(client.server_pid(), std::process::id());
            let mut received = Vec::new();
            client
                .read_to_end(&mut received)
                .await
                .expect("read snapshot to EOF");
            assert_eq!(received, payload);

            server_task.await.expect("server task join");
        }

        #[tokio::test]
        async fn live_named_pipe_first_instance_rejects_squatting_with_pipe_already_held() {
            let pipe_name = unique_test_pipe_name("squat");
            let _first = WindowsNamedPipeListener::bind(&pipe_name).expect("first bind");

            // Second bind on the exact same pipe name MUST fail closed with PipeAlreadyHeld.
            let second_err = WindowsNamedPipeListener::bind(&pipe_name)
                .expect_err("second bind must fail closed when pipe is already held");
            assert_eq!(
                second_err,
                WinProcError::PipeAlreadyHeld {
                    pipe_name: pipe_name.clone()
                }
            );
        }

        #[tokio::test]
        async fn live_named_pipe_client_and_probe_reject_insecure_everyone_dacl() {
            let pipe_name = unique_test_pipe_name("insecure-wd");
            let sid = current_user_sid_string().expect("current user SID");

            // 1. Protected DACL granting Everyone (`WD`) read access MUST fail closed!
            let bad_sddl_wd = format!("D:P(A;;GA;;;{sid})(A;;GR;;;WD)");
            let _bad_server = create_pipe_instance(
                &pipe_name,
                &bad_sddl_wd,
                WindowsPipeAccess::Bidirectional,
                true,
            )
            .expect("create insecure test pipe with WD ACE");

            let probe_err = probe_windows_pipe_security(&pipe_name)
                .expect_err("probe must reject pipe with WD ACE");
            assert!(
                matches!(probe_err, WinProcError::InsecurePipeSecurity(_)),
                "expected InsecurePipeSecurity from probe, got: {probe_err:?}"
            );

            // Re-create a fresh waiting instance for the async client connect test.
            drop(_bad_server);
            let _bad_server2 = create_pipe_instance(
                &pipe_name,
                &bad_sddl_wd,
                WindowsPipeAccess::Bidirectional,
                true,
            )
            .expect("create second insecure test pipe");
            let conn_err =
                AuthenticatedNamedPipeClient::connect(&pipe_name, Duration::from_secs(1))
                    .await
                    .expect_err("client connect must reject pipe with WD ACE");
            assert!(
                matches!(conn_err, WinProcError::InsecurePipeSecurity(_)),
                "expected InsecurePipeSecurity from client connect, got: {conn_err:?}"
            );

            // 2. Unprotected DACL (missing `D:P`) MUST also fail closed!
            let pipe_unprot = unique_test_pipe_name("insecure-unprot");
            let bad_sddl_unprot = format!("D:(A;;GA;;;{sid})(A;;GA;;;S-1-5-18)");
            let _unprot_server = create_pipe_instance(
                &pipe_unprot,
                &bad_sddl_unprot,
                WindowsPipeAccess::Bidirectional,
                true,
            )
            .expect("create unprotected test pipe");
            let unprot_err =
                AuthenticatedNamedPipeClient::connect(&pipe_unprot, Duration::from_secs(1))
                    .await
                    .expect_err("client connect must reject unprotected pipe DACL");
            assert!(
                matches!(unprot_err, WinProcError::InsecurePipeSecurity(_)),
                "expected InsecurePipeSecurity for unprotected DACL, got: {unprot_err:?}"
            );
        }

        #[test]
        fn cross_process_pipe_client_helper() {
            let Ok(pipe_name) = std::env::var("HOGMAN_WIN_PROC_PIPE_HELPER_TARGET") else {
                return;
            };
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build helper tokio rt");
            rt.block_on(async move {
                let mut client =
                    AuthenticatedNamedPipeClient::connect(&pipe_name, Duration::from_secs(5))
                        .await
                        .expect("helper connect authenticated pipe");
                assert_ne!(
                    client.server_pid(),
                    std::process::id(),
                    "helper must connect to distinct parent server PID"
                );
                client.write_all(b"from-child").await.expect("helper write");
                client.flush().await.expect("helper flush");
                let mut ack = [0u8; 11];
                client.read_exact(&mut ack).await.expect("helper read ack");
                assert_eq!(&ack, b"from-parent");
            });
        }

        #[tokio::test]
        async fn live_named_pipe_cross_process_same_user_verification() {
            let pipe_name = unique_test_pipe_name("cross-proc");
            let mut listener = WindowsNamedPipeListener::bind(&pipe_name).expect("bind pipe");
            let exe = std::env::current_exe().expect("current_exe");

            let child = Command::new(exe)
                .args([
                    "--exact",
                    "pipe::windows_pipe_impl::tests::cross_process_pipe_client_helper",
                ])
                .env("HOGMAN_WIN_PROC_PIPE_HELPER_TARGET", &pipe_name)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn pipe helper child");

            let child_pid = child.id();
            assert_ne!(child_pid, std::process::id());

            let mut srv = listener.accept().await.expect("accept cross-process child");
            assert_eq!(srv.peer_pid(), child_pid);

            let mut msg = [0u8; 10];
            srv.read_exact(&mut msg).await.expect("read child msg");
            assert_eq!(&msg, b"from-child");
            srv.write_all(b"from-parent").await.expect("write ack");
            srv.flush().await.expect("flush ack");
            drop(srv);

            let output = child.wait_with_output().expect("wait helper child");
            assert!(
                output.status.success(),
                "helper child failed: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }

        #[test]
        fn live_normalize_windows_state_dir_for_pipe_is_read_only_and_deterministic() {
            let unique = format!(
                "hm-wp-norm-{}-{}",
                std::process::id(),
                PIPE_TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let absent_dir = std::env::temp_dir().join(&unique).join("nested-state");
            assert!(!absent_dir.exists());

            let norm_a = normalize_windows_state_dir_for_pipe(&absent_dir);
            let norm_b = normalize_windows_state_dir_for_pipe(&absent_dir.join("sub").join(".."));
            assert!(!absent_dir.exists(), "normalizer MUST NOT create state_dir");
            assert!(!norm_a.starts_with(r"\\?\"));
            assert_eq!(norm_a, norm_b);

            let p1 = default_windows_pipe_name(WindowsPipeRole::DaemonSnapshot, &absent_dir)
                .expect("default daemon pipe");
            let p2 = default_windows_pipe_name(WindowsPipeRole::LocalIpc, &absent_dir)
                .expect("default ipc pipe");
            assert!(p1.starts_with(r"\\.\pipe\hogman-daemon-"));
            assert!(p2.starts_with(r"\\.\pipe\hogman-ipc-"));
            assert_ne!(p1, p2);
            assert!(
                !absent_dir.exists(),
                "default_windows_pipe_name MUST NOT create state_dir"
            );
        }

        #[test]
        fn live_normalize_windows_state_dir_for_pipe_expands_8_3_ancestor_with_parent_dir_tail() {
            let unique = format!(
                "hm-wp-longname-ancestor-{}-{}",
                std::process::id(),
                PIPE_TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let long_ancestor = std::env::temp_dir().join(&unique);
            std::fs::create_dir_all(&long_ancestor).expect("create long-named ancestor");

            let expected =
                normalize_windows_state_dir_for_pipe(&long_ancestor.join("nested-state"));

            // Collect alternate spellings of the existing ancestor: wrong-case, verbatim `\\?\`,
            // and the real NTFS 8.3 short path when 8.3 generation is enabled on the volume.
            let mut ancestor_variants: Vec<std::path::PathBuf> = vec![
                long_ancestor.clone(),
                std::path::PathBuf::from(long_ancestor.to_string_lossy().to_uppercase()),
                std::path::PathBuf::from(format!(r"\\?\{}", long_ancestor.display())),
            ];
            if let Some(parent) = long_ancestor.parent()
                && let Some(parent_str) = parent.to_str()
                && let Ok(output) = std::process::Command::new("cmd")
                    .args(["/c", "dir", "/a", "/x", parent_str])
                    .output()
                && output.status.success()
            {
                let listing = String::from_utf8_lossy(&output.stdout);
                let suffix = format!(" {unique}");
                for line in listing.lines() {
                    if line.trim_end().ends_with(&suffix) {
                        for token in line.split_whitespace() {
                            if token.contains('~') && token != unique {
                                let short_path = parent.join(token);
                                if short_path.exists() {
                                    ancestor_variants.push(short_path.clone());
                                    ancestor_variants.push(std::path::PathBuf::from(format!(
                                        r"\\?\{}",
                                        short_path.display()
                                    )));
                                }
                            }
                        }
                    }
                }
            }

            // Before creating `nested-state`: every variant with and without `sub\..` / `.`
            // must expand the existing ancestor identically and remain read-only.
            for variant in &ancestor_variants {
                let target = variant.join("nested-state");
                assert_eq!(
                    normalize_windows_state_dir_for_pipe(&target),
                    expected,
                    "pre-create direct mismatch for {}",
                    target.display()
                );
                let with_parent = target.join("sub").join("..");
                assert_eq!(
                    normalize_windows_state_dir_for_pipe(&with_parent),
                    expected,
                    "pre-create sub/.. mismatch for {}",
                    with_parent.display()
                );
                let with_cur = target.join(".");
                assert_eq!(
                    normalize_windows_state_dir_for_pipe(&with_cur),
                    expected,
                    "pre-create /. mismatch for {}",
                    with_cur.display()
                );
            }
            assert!(
                !long_ancestor.join("nested-state").exists(),
                "normalizer MUST NOT create absent child directory"
            );

            // After creating `nested-state`: every variant must still normalize identically to
            // the pre-creation value so pipe names never drift across first-run directory creation.
            std::fs::create_dir_all(long_ancestor.join("nested-state"))
                .expect("create nested-state");
            for variant in &ancestor_variants {
                let target = variant.join("nested-state");
                assert_eq!(
                    normalize_windows_state_dir_for_pipe(&target),
                    expected,
                    "post-create direct mismatch for {}",
                    target.display()
                );
                let with_parent = target.join("sub").join("..");
                assert_eq!(
                    normalize_windows_state_dir_for_pipe(&with_parent),
                    expected,
                    "post-create sub/.. mismatch for {}",
                    with_parent.display()
                );
            }

            let _ = std::fs::remove_dir_all(&long_ancestor);
        }
    }
}

#[cfg(windows)]
pub use windows_pipe_impl::{
    AuthenticatedNamedPipeClient, AuthenticatedNamedPipeServer, WindowsNamedPipeListener,
    WindowsPipeAccess, default_windows_pipe_name, probe_windows_pipe_security,
};

#[cfg(test)]
mod tests {
    use super::*;

    const USER_SID: &str = "S-1-5-21-1000-2000-3000-1001";
    const OTHER_SID: &str = "S-1-5-21-1000-2000-3000-1002";

    #[test]
    fn derive_windows_pipe_name_is_deterministic_domain_separated_and_valid() {
        let state_a = normalize_windows_state_dir_str(r"\\?\C:\ProgramData\Hogman\State\");
        let state_b = normalize_windows_state_dir_str("c:/programdata/hogman/foo/../state/.");
        assert_eq!(state_a, r"c:\programdata\hogman\state");
        assert_eq!(state_a, state_b);

        let daemon_a =
            derive_windows_pipe_name(WindowsPipeRole::DaemonSnapshot, USER_SID, &state_a).unwrap();
        let daemon_b =
            derive_windows_pipe_name(WindowsPipeRole::DaemonSnapshot, USER_SID, &state_b).unwrap();
        let ipc_a =
            derive_windows_pipe_name(WindowsPipeRole::LocalIpc, USER_SID, &state_a).unwrap();
        let daemon_other_user =
            derive_windows_pipe_name(WindowsPipeRole::DaemonSnapshot, OTHER_SID, &state_a).unwrap();
        let daemon_dev_state = derive_windows_pipe_name(
            WindowsPipeRole::DaemonSnapshot,
            USER_SID,
            r"c:\programdata\hogman-dev\state",
        )
        .unwrap();

        assert_eq!(daemon_a, daemon_b);
        assert!(daemon_a.starts_with(r"\\.\pipe\hogman-daemon-"));
        assert!(ipc_a.starts_with(r"\\.\pipe\hogman-ipc-"));
        // `\\.\pipe\hogman-daemon-` (23) + 32 hex = 55; `\\.\pipe\hogman-ipc-` (20) + 32 hex = 52.
        assert_eq!(daemon_a.len(), 55);
        assert_eq!(ipc_a.len(), 52);
        assert!(
            daemon_a[23..]
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        );
        assert!(
            ipc_a[20..]
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        );

        // Role, SID, and state_dir must all separate cleanly.
        assert_ne!(daemon_a, ipc_a);
        assert_ne!(daemon_a, daemon_other_user);
        assert_ne!(daemon_a, daemon_dev_state);

        // Reject invalid SIDs, empty state_dir, or NUL bytes.
        assert!(derive_windows_pipe_name(WindowsPipeRole::LocalIpc, "", &state_a).is_err());
        assert!(
            derive_windows_pipe_name(WindowsPipeRole::LocalIpc, "S-1-5-18\0", &state_a).is_err()
        );
        assert!(derive_windows_pipe_name(WindowsPipeRole::LocalIpc, USER_SID, "").is_err());
        assert!(
            derive_windows_pipe_name(WindowsPipeRole::LocalIpc, USER_SID, "c:\\state\0x").is_err()
        );
    }

    #[test]
    fn normalize_windows_state_dir_handles_verbatim_unc_drive_root_and_dots() {
        assert_eq!(normalize_windows_state_dir_str(r"C:\"), r"c:\");
        assert_eq!(normalize_windows_state_dir_str(r"\\?\D:\"), r"d:\");
        assert_eq!(
            normalize_windows_state_dir_str(r"\\?\UNC\fileserver\share\dir\..\state\"),
            r"\\fileserver\share\state"
        );
        assert_eq!(
            normalize_windows_state_dir_str(r"C:\ProgramData\hogman\..\..\..\state"),
            r"c:\state"
        );
        assert_eq!(
            normalize_windows_state_dir_for_pipe(Path::new(r"\\?\C:\ProgramData\Hogman\")),
            r"c:\programdata\hogman"
        );
        assert_eq!(
            lexically_clean_path(Path::new("/a/b/nested-state/sub/..")),
            Path::new("/a/b/nested-state")
        );
        assert_eq!(
            lexically_clean_path(Path::new("/a/./b/../nested-state/.")),
            Path::new("/a/nested-state")
        );
    }

    #[test]
    fn validate_windows_pipe_name_enforces_local_single_segment_and_bounds() {
        assert!(validate_windows_pipe_name(r"\\.\pipe\hogman-ipc-0123456789abcdef").is_ok());

        let max_valid = format!(
            r"\\.\pipe\{}",
            "a".repeat(MAX_WINDOWS_PIPE_NAME_CHARS - WINDOWS_LOCAL_PIPE_PREFIX.len())
        );
        assert_eq!(max_valid.len(), MAX_WINDOWS_PIPE_NAME_CHARS);
        assert!(validate_windows_pipe_name(&max_valid).is_ok());

        let over_max = format!("{max_valid}b");
        assert!(matches!(
            validate_windows_pipe_name(&over_max),
            Err(WinProcError::InvalidPipeName(_))
        ));

        for bad in [
            "",
            r"\\.\pipe\",
            r"\\.\pipe\.",
            r"\\.\pipe\..",
            r"\\.\pipe\a..b",
            r"\\.\pipe\sub\name",
            r"\\.\pipe\sub/name",
            r"\\remote-host\pipe\hogman",
            r"//./pipe/hogman",
            "\\\\.\\pipe\\bad\0nul",
            "\\\\.\\pipe\\bad\nctrl",
            "\\\\.\\pipe\\bad\x7fdel",
        ] {
            assert!(
                matches!(
                    validate_windows_pipe_name(bad),
                    Err(WinProcError::InvalidPipeName(_))
                ),
                "must reject invalid pipe name: {bad:?}"
            );
        }
    }

    #[test]
    fn build_owner_only_pipe_sddl_emits_protected_ga_and_deduplicates() {
        assert_eq!(
            build_owner_only_pipe_sddl(USER_SID).unwrap(),
            "D:P(A;;GA;;;S-1-5-21-1000-2000-3000-1001)(A;;GA;;;S-1-5-18)(A;;GA;;;S-1-5-32-544)"
        );
        assert_eq!(
            build_owner_only_pipe_sddl(SYSTEM_SID).unwrap(),
            "D:P(A;;GA;;;S-1-5-18)(A;;GA;;;S-1-5-32-544)"
        );
        assert_eq!(
            build_owner_only_pipe_sddl(BUILTIN_ADMINS_SID).unwrap(),
            "D:P(A;;GA;;;S-1-5-32-544)(A;;GA;;;S-1-5-18)"
        );
        assert!(build_owner_only_pipe_sddl("S-1-5-18)(A;;GA;;;WD").is_err());
    }

    #[test]
    fn verify_private_pipe_sddl_enforces_owner_protected_dacl_and_strict_trustees() {
        // Valid owner + protected DACL combinations (including elevated BA / SY owner).
        for good in [
            format!("O:{USER_SID}D:P(A;;GA;;;{USER_SID})(A;;GA;;;SY)(A;;GA;;;BA)"),
            format!("O:{USER_SID}D:P(A;;GA;;;{USER_SID})(A;;GA;;;S-1-5-18)(A;;GA;;;S-1-5-32-544)"),
            format!("O:BAD:PAI(A;;GA;;;{USER_SID})(A;;GA;;;SY)(A;;GA;;;BA)"),
            format!("O:SYD:PAR(A;;GA;;;{USER_SID})(A;;GA;;;SY)(A;;GA;;;BA)"),
            // Deny ACE for WD does not grant access.
            format!("O:{USER_SID}D:P(D;;GA;;;WD)(A;;GA;;;{USER_SID})(A;;GA;;;SY)(A;;GA;;;BA)"),
        ] {
            verify_private_pipe_sddl(&good, USER_SID)
                .unwrap_or_else(|e| panic!("expected valid pipe SDDL '{good}', got: {e}"));
        }

        // Built-in local Administrator (-500) SDDL `LA` alias accepted ONLY for -500 SID.
        const LOCAL_ADMIN_SID: &str = "S-1-5-21-1326781838-1725453237-3268527573-500";
        verify_private_pipe_sddl(
            "O:LAD:P(A;;GA;;;LA)(A;;GA;;;SY)(A;;GA;;;BA)",
            LOCAL_ADMIN_SID,
        )
        .expect("LA alias must pass for -500 local admin");
        assert!(
            verify_private_pipe_sddl(
                &format!("O:{USER_SID}D:P(A;;GA;;;{USER_SID})(A;;GA;;;LA)"),
                USER_SID,
            )
            .is_err(),
            "LA alias must be rejected for non-500 user"
        );

        // Must reject EVERY untrusted owner, missing/NULL/unprotected DACL, or untrusted Allow ACE!
        for bad in [
            // Untrusted owner
            format!("O:{OTHER_SID}D:P(A;;GA;;;{USER_SID})"),
            format!("O:WDD:P(A;;GA;;;{USER_SID})"),
            // Missing owner
            format!("D:P(A;;GA;;;{USER_SID})"),
            // Missing / NULL / empty DACL
            format!("O:{USER_SID}"),
            format!("O:{USER_SID}D:NO_DACL"),
            format!("O:{USER_SID}D:P"),
            // Unprotected DACL (missing P flag)
            format!("O:{USER_SID}D:(A;;GA;;;{USER_SID})(A;;GA;;;SY)(A;;GA;;;BA)"),
            format!("O:{USER_SID}D:AI(A;;GA;;;{USER_SID})(A;;GA;;;SY)(A;;GA;;;BA)"),
            // Untrusted trustees: Everyone (WD), Authenticated Users (AU), Users (BU),
            // Anonymous (AN), AppContainer (AC / S-1-15-2-1), TrustedInstaller (TI),
            // Creator Owner (CO), foreign user SID — even for read-only (`GR`)!
            format!("O:{USER_SID}D:P(A;;GA;;;{USER_SID})(A;;GR;;;WD)"),
            format!("O:{USER_SID}D:P(A;;GA;;;{USER_SID})(A;;GR;;;S-1-1-0)"),
            format!("O:{USER_SID}D:P(A;;GA;;;{USER_SID})(A;;GR;;;AU)"),
            format!("O:{USER_SID}D:P(A;;GA;;;{USER_SID})(A;;GR;;;S-1-5-11)"),
            format!("O:{USER_SID}D:P(A;;GA;;;{USER_SID})(A;;GR;;;BU)"),
            format!("O:{USER_SID}D:P(A;;GA;;;{USER_SID})(A;;GR;;;S-1-5-32-545)"),
            format!("O:{USER_SID}D:P(A;;GA;;;{USER_SID})(A;;GR;;;AN)"),
            format!("O:{USER_SID}D:P(A;;GA;;;{USER_SID})(A;;GR;;;AC)"),
            format!("O:{USER_SID}D:P(A;;GA;;;{USER_SID})(A;;GR;;;S-1-15-2-1)"),
            format!("O:{USER_SID}D:P(A;;GA;;;{USER_SID})(A;;GA;;;TI)"),
            format!("O:{USER_SID}D:P(A;;GA;;;{USER_SID})(A;IO;GA;;;CO)"),
            format!("O:{USER_SID}D:P(A;;GA;;;{USER_SID})(A;;GR;;;{OTHER_SID})"),
            // Conditional Allow ACE (`XA`) to untrusted SID
            format!("O:{USER_SID}D:P(A;;GA;;;{USER_SID})(XA;;GR;;;WD;(Member_of {{SID(WD)}}))"),
            // Malformed SDDL / unrecognized ACE type
            format!("O:{USER_SID}D:P(ZZ;;GA;;;{USER_SID})"),
            "".to_owned(),
        ] {
            assert!(
                verify_private_pipe_sddl(&bad, USER_SID).is_err(),
                "must reject insecure pipe SDDL: {bad:?}"
            );
        }
    }
}
