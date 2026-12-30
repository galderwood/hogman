//! Minimal, audited Windows Win32 FFI wrapper for:
//! 1. Fail-closed same-SID loopback TCP and UDP peer verification (`GetExtendedTcpTable`,
//!    `GetExtendedUdpTable`, `OpenProcess`, `OpenProcessToken`, `GetTokenInformation` for
//!    `TokenUser`, `TokenIsAppContainer`, and `TokenIntegrityLevel`, `EqualSid`), rejecting
//!    AppContainer sandboxes (`TokenIsAppContainer != 0`) and below-Medium integrity peers
//!    (`RID < 0x2000`).
//! 2. Handle-based, reparse-point-safe Windows Security Descriptor (`SDDL`) inspection and
//!    protected DACL enforcement (`CreateFileW`, `GetFileInformationByHandle`,
//!    `GetSecurityInfo`, `SetSecurityInfo`), eliminating slow per-call `powershell.exe`
//!    subprocesses. Protected private DACLs grant Full Control strictly to the current user
//!    SID, `NT AUTHORITY\SYSTEM` (`S-1-5-18`), and `BUILTIN\Administrators` (`S-1-5-32-544`).
//! 3. Non-roaming local user DPAPI hot-key protection (`CryptProtectData` /
//!    `CryptUnprotectData` with `CRYPTPROTECT_UI_FORBIDDEN`, never `CRYPTPROTECT_LOCAL_MACHINE`),
//!    with explicit `ZeroizingLocalAllocGuard` memory scrubbing before `LocalFree`.
//!
//! Why this crate exists:
//! - Isolating the small, audited Win32 FFI surface here preserves `#![forbid(unsafe_code)]`
//!   across `hogman-cli`, `hogman-hostd`, `hogman-acme`, `hogman-net`, and `hogman-dag`.
//! - On non-Windows targets, this crate compiles with zero `unsafe` code and zero platform
//!   dependencies while keeping pure decoding, bounds-validation, matching, SID-validation,
//!   DPAPI entropy framing, token-isolation checks, and SDDL-construction logic unit-tested
//!   across every OS.
//!
//! Security note on Windows UDP peer verification:
//! - Unlike `MIB_TCPROW_OWNER_PID` / `MIB_TCP6ROW_OWNER_PID`, Windows's `MIB_UDPROW_OWNER_PID`
//!   and `MIB_UDP6ROW_OWNER_PID` expose only the local bind `(local_ip, local_port, dwOwningPid)`
//!   with no remote endpoint. Per-datagram loopback UDP verification on Windows is therefore
//!   weaker than TCP's exact 4-tuple check: it proves that at least one local UDP socket is
//!   bound to `(peer_ip | wildcard, peer_port)` and that **every** matching socket belongs to
//!   the current process's user SID at Medium+ integrity outside an AppContainer (failing closed
//!   on `ERROR_ACCESS_DENIED`, dead PID, invalid SID, AppContainer/Low-IL token, or any SID
//!   mismatch to defeat multi-user `SO_REUSEADDR` / wildcard hijacks).

#![deny(unsafe_code)]

pub mod pipe;
pub mod sddl;

use std::error::Error;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub use pipe::{
    MAX_WINDOWS_PIPE_NAME_CHARS, WINDOWS_LOCAL_PIPE_PREFIX, WindowsPipeRole,
    build_owner_only_pipe_sddl, derive_windows_pipe_name, normalize_windows_state_dir_for_pipe,
    normalize_windows_state_dir_str, validate_windows_pipe_name,
};
pub use sddl::verify_private_pipe_sddl;

#[cfg(windows)]
pub use pipe::{
    AuthenticatedNamedPipeClient, AuthenticatedNamedPipeServer, WindowsNamedPipeListener,
    WindowsPipeAccess, default_windows_pipe_name, probe_windows_pipe_security,
};

/// Canonical NTFS Mark-of-the-Web (`:Zone.Identifier`) payload marking received files as
/// Internet Zone (`ZoneId=3`).
pub const MOTW_ZONE_IDENTIFIER_PAYLOAD: &[u8] = b"[ZoneTransfer]\r\nZoneId=3\r\n";

/// Hard upper bound (`32,768` UTF-16 code units) on `GetFinalPathNameByHandleW` output buffers.
pub const MAX_WIN32_EXTENDED_PATH_UNITS: usize = 32_768;

/// Maximum retries when `GetExtendedTcpTable` / `GetExtendedUdpTable` reports
/// `ERROR_INSUFFICIENT_BUFFER` due to concurrent socket table growth.
pub const MAX_TABLE_RETRIES: usize = 8;

/// Hard upper bound (`16 MiB`) on IP Helper table buffer allocations.
pub const MAX_TABLE_BYTES: usize = 16 * 1024 * 1024;

/// Extra headroom (`4 KiB`) added when sizing IP Helper table buffers to absorb churn.
pub const HEADROOM_BYTES: usize = 4096;

/// Hard upper bound (`64 KiB`) on `GetTokenInformation(TokenUser / TokenIntegrityLevel)` buffers.
pub const MAX_TOKEN_USER_BYTES: usize = 64 * 1024;

/// Hard upper bound (`64 KiB`) on DPAPI plaintext input/output buffers.
pub const MAX_DPAPI_PLAINTEXT_BYTES: usize = 64 * 1024;

/// Hard upper bound (`64 KiB`) on DPAPI ciphertext input/output buffers.
pub const MAX_DPAPI_CIPHERTEXT_BYTES: usize = 64 * 1024;

/// Hard upper bound (`1 KiB`) on DPAPI optional entropy buffers.
pub const MAX_DPAPI_ENTROPY_BYTES: usize = 1024;

/// Minimum required Windows Mandatory Integrity Level RID (`SECURITY_MANDATORY_MEDIUM_RID`,
/// `0x2000` / `8192`) for loopback TCP/UDP peers.
pub const MIN_PEER_INTEGRITY_RID: u32 = 0x2000;

/// Maximum permitted byte length of a DPAPI hot-key slot identifier.
const MAX_DPAPI_SLOT_NAME_BYTES: usize = 128;

/// Domain separation prefix for Hogman Windows DPAPI additional entropy (`v1`).
const DPAPI_ENTROPY_DOMAIN_PREFIX: &[u8] = b"hogman-dpapi-v1\0";

/// Numeric value of `MIB_TCP_STATE_ESTAB` (`5`) shared by pure-Rust matching logic and tests.
const MIB_TCP_STATE_ESTAB_VALUE: u32 = 5;

/// Well-known numeric SID for `NT AUTHORITY\SYSTEM` (`SY`).
const SYSTEM_SID: &str = "S-1-5-18";

/// Well-known numeric SID for `BUILTIN\Administrators` (`BA`).
const BUILTIN_ADMINS_SID: &str = "S-1-5-32-544";

/// Fail-closed error returned by Windows peer-SID verification, DPAPI helpers, and Win32 ACL helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinProcError {
    /// No matching socket row was present in the Windows IP Helper table.
    NotFound,
    /// Multiple TCP rows matched the exact 4-tuple (rejected fail-closed even for the same PID).
    Ambiguous { count: usize },
    /// Owning process PID was `0` or its token user SID did not match the current process SID.
    PidMismatch { pid: u32 },
    /// Owning process runs inside a Windows AppContainer sandbox (`TokenIsAppContainer != 0`).
    AppContainerPeer { pid: u32 },
    /// Owning process Mandatory Integrity Level is below Medium (`0x2000`).
    LowIntegrityPeer { pid: u32, rid: u32 },
    /// Win32 denied access (`ERROR_ACCESS_DENIED`), e.g. inspecting another user's or elevated PID.
    AccessDenied {
        call: &'static str,
        pid: Option<u32>,
    },
    /// IP Helper table exceeded [`MAX_TABLE_BYTES`].
    TableTooLarge { requested_bytes: usize },
    /// IP Helper table continued growing beyond [`MAX_TABLE_RETRIES`] attempts.
    TableUnstable { retries: usize },
    /// Kernel-reported `dwNumEntries` exceeded the allocated buffer or overflowed bounds math.
    TruncatedTable { call: &'static str },
    /// Input path was empty or contained an interior NUL code unit.
    InvalidPath(String),
    /// Path carried `FILE_ATTRIBUTE_REPARSE_POINT` when reparse points were disallowed.
    ReparsePoint(String),
    /// SID failed `IsValidSid` or strict `S-1-[0-9-]+` string validation.
    InvalidSid(String),
    /// Parsed SDDL produced a missing or NULL DACL (which would grant Everyone full control).
    NullDacl,
    /// Invalid input supplied to a DPAPI entropy or protect/unprotect helper.
    InvalidDpapiInput(String),
    /// DPAPI returned a blob larger than the configured safety cap.
    DpapiOutputTooLarge { bytes: usize, max_bytes: usize },
    /// Windows DPAPI master key state is unavailable (`NTE_BAD_KEY_STATE`), e.g. unloaded user
    /// profile or OpenSSH pubkey S4U logon without cached user DPAPI credentials.
    DpapiKeyStateUnavailable,
    /// Named pipe failed `FILE_FLAG_FIRST_PIPE_INSTANCE` bind because another process or user
    /// already holds the pipe name (`ERROR_ACCESS_DENIED` or `ERROR_PIPE_BUSY`).
    PipeAlreadyHeld { pipe_name: String },
    /// Named pipe path was not a valid local single-segment `\\.\pipe\<name>` path.
    InvalidPipeName(String),
    /// Named pipe kernel object owner or DACL failed strict private-pipe verification.
    InsecurePipeSecurity(String),
    /// Timed out waiting on `ERROR_PIPE_BUSY` while connecting to or probing a named pipe.
    PipeConnectTimeout { pipe_name: String },
    /// Named pipe does not exist (`ERROR_FILE_NOT_FOUND`).
    PipeNotFound { pipe_name: String },
    /// NTFS file identity (`dwVolumeSerialNumber`, `nFileIndexHigh`, `nFileIndexLow`) changed
    /// between base handle inspection and `:Zone.Identifier` ADS open (TOCTOU swap rejected).
    FileIdentityMismatch { detail: String },
    /// A Win32 API call failed with an OS error code.
    Win32Error { call: &'static str, code: u32 },
}

impl fmt::Display for WinProcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("matching Windows socket not found"),
            Self::Ambiguous { count } => {
                write!(f, "ambiguous Windows TCP socket match ({count} rows)")
            }
            Self::PidMismatch { pid } => {
                write!(f, "Windows peer PID {pid} does not match current user SID")
            }
            Self::AppContainerPeer { pid } => write!(
                f,
                "Windows peer PID {pid} runs inside an AppContainer sandbox and is rejected"
            ),
            Self::LowIntegrityPeer { pid, rid } => write!(
                f,
                "Windows peer PID {pid} integrity level 0x{rid:x} is below Medium (0x{MIN_PEER_INTEGRITY_RID:x})"
            ),
            Self::AccessDenied {
                call,
                pid: Some(pid),
            } => write!(f, "Win32 {call} access denied for PID {pid}"),
            Self::AccessDenied { call, pid: None } => {
                write!(f, "Win32 {call} access denied")
            }
            Self::TableTooLarge { requested_bytes } => write!(
                f,
                "Windows IP Helper table size {requested_bytes} exceeds limit {MAX_TABLE_BYTES}"
            ),
            Self::TableUnstable { retries } => {
                write!(
                    f,
                    "Windows IP Helper table unstable after {retries} retries"
                )
            }
            Self::TruncatedTable { call } => {
                write!(f, "Windows IP Helper table from {call} failed bounds check")
            }
            Self::InvalidPath(msg) => write!(f, "invalid Windows path: {msg}"),
            Self::ReparsePoint(path) => {
                write!(f, "refusing Windows reparse point at '{path}'")
            }
            Self::InvalidSid(msg) => write!(f, "invalid Windows SID: {msg}"),
            Self::NullDacl => f.write_str("refusing missing or NULL Windows DACL"),
            Self::InvalidDpapiInput(msg) => write!(f, "invalid Windows DPAPI input: {msg}"),
            Self::DpapiOutputTooLarge { bytes, max_bytes } => write!(
                f,
                "Windows DPAPI output size {bytes} exceeds limit {max_bytes}"
            ),
            Self::DpapiKeyStateUnavailable => f.write_str(
                "Windows DPAPI key state is unavailable (NTE_BAD_KEY_STATE): the Windows user profile DPAPI master key is not loaded (for example, an OpenSSH pubkey S4U session without cached logon credentials). Run Hogman from an interactive Windows user session or a logged-in scheduled task.",
            ),
            Self::PipeAlreadyHeld { pipe_name } => write!(
                f,
                "Windows named pipe '{pipe_name}' is already held by another user or process"
            ),
            Self::InvalidPipeName(msg) => write!(f, "invalid Windows pipe name: {msg}"),
            Self::InsecurePipeSecurity(msg) => write!(f, "insecure Windows named pipe: {msg}"),
            Self::PipeConnectTimeout { pipe_name } => write!(
                f,
                "timed out connecting to busy Windows named pipe '{pipe_name}'"
            ),
            Self::PipeNotFound { pipe_name } => {
                write!(f, "Windows named pipe '{pipe_name}' not found")
            }
            Self::FileIdentityMismatch { detail } => {
                write!(f, "Windows file identity mismatch during MOTW stamp: {detail}")
            }
            Self::Win32Error { call, code } => {
                write!(f, "Win32 {call} failed with error code {code}")
            }
        }
    }
}

impl Error for WinProcError {}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TcpRow {
    pub state: u32,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub owning_pid: u32,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UdpRow {
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub owning_pid: u32,
}

#[allow(dead_code)]
pub(crate) fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Decodes a Win32 IP Helper port (`dwLocalPort` / `dwRemotePort`), masking the upper 16
/// uninitialized bits and converting the low 16 bits from network byte order.
#[allow(dead_code)]
pub(crate) fn decode_win32_port(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

/// Decodes a Win32 IP Helper IPv4 address (`dwLocalAddr` / `dwRemoteAddr`) stored in
/// network byte order inside a native-endian `u32`.
#[allow(dead_code)]
pub(crate) fn decode_win32_ipv4(raw: u32) -> Ipv4Addr {
    Ipv4Addr::from(raw.to_ne_bytes())
}

/// Decodes a Win32 IP Helper IPv6 address (`ucLocalAddr` / `ucRemoteAddr`), unmapping
/// IPv4-mapped `::ffff:a.b.c.d` addresses into `IpAddr::V4`.
#[allow(dead_code)]
pub(crate) fn decode_win32_ipv6(bytes: [u8; 16]) -> IpAddr {
    unmap_ip(IpAddr::V6(Ipv6Addr::from(bytes)))
}

/// Validates that `table_offset + num_entries * row_size <= buf_bytes` using checked
/// arithmetic, failing closed with [`WinProcError::TruncatedTable`] on overflow or truncation.
#[allow(dead_code)]
pub(crate) fn validate_table_len(
    table_offset: usize,
    row_size: usize,
    num_entries: u32,
    buf_bytes: usize,
    call: &'static str,
) -> Result<usize, WinProcError> {
    let count = usize::try_from(num_entries).map_err(|_| WinProcError::TruncatedTable { call })?;
    let rows_bytes = count
        .checked_mul(row_size)
        .ok_or(WinProcError::TruncatedTable { call })?;
    let needed = table_offset
        .checked_add(rows_bytes)
        .ok_or(WinProcError::TruncatedTable { call })?;
    if needed > buf_bytes {
        return Err(WinProcError::TruncatedTable { call });
    }
    Ok(count)
}

/// Validates and normalizes a loopback peer/server tuple, rejecting zero ports, mismatched
/// IP families, and self-addressed tuples.
#[allow(dead_code)]
pub(crate) fn normalize_peer_tuple(
    a_ip: IpAddr,
    a_port: u16,
    b_ip: IpAddr,
    b_port: u16,
) -> Result<(IpAddr, u16, IpAddr, u16), WinProcError> {
    let a_ip = unmap_ip(a_ip);
    let b_ip = unmap_ip(b_ip);
    if a_port == 0
        || b_port == 0
        || a_ip.is_ipv4() != b_ip.is_ipv4()
        || (a_ip == b_ip && a_port == b_port)
    {
        return Err(WinProcError::NotFound);
    }
    Ok((a_ip, a_port, b_ip, b_port))
}

/// Scans decoded TCP rows for an `ESTABLISHED` client socket matching the exact 4-tuple
/// `(local == peer_ip:peer_port, remote == server_ip:server_port)`.
///
/// Fails closed unless the **exact** match count is `1` (`0` -> `NotFound`, `>= 2` ->
/// `Ambiguous`, even if every duplicate row reports the same PID).
#[allow(dead_code)]
pub(crate) fn match_tcp_peer_pid(
    rows: &[TcpRow],
    peer_ip: IpAddr,
    peer_port: u16,
    server_ip: IpAddr,
    server_port: u16,
) -> Result<u32, WinProcError> {
    let mut match_count = 0usize;
    let mut matched_pid = 0u32;

    for row in rows {
        if row.state == MIB_TCP_STATE_ESTAB_VALUE
            && row.local_ip == peer_ip
            && row.local_port == peer_port
            && row.remote_ip == server_ip
            && row.remote_port == server_port
        {
            match_count += 1;
            matched_pid = row.owning_pid;
        }
    }

    match match_count {
        0 => Err(WinProcError::NotFound),
        1 => Ok(matched_pid),
        count => Err(WinProcError::Ambiguous { count }),
    }
}

/// Scans decoded UDP rows for **every** socket bound to `peer_port` on either `peer_ip` or
/// an unspecified wildcard address (`0.0.0.0` / `::`), invoking `verify_pid` on every
/// matching row's owning PID.
///
/// Fails closed with [`WinProcError::NotFound`] when zero rows match, and propagates the
/// first `verify_pid` error immediately so any foreign/elevated/dead socket sharing the
/// port fails verification.
#[allow(dead_code)]
pub(crate) fn verify_udp_peer_rows<F>(
    rows: &[UdpRow],
    peer_ip: IpAddr,
    peer_port: u16,
    mut verify_pid: F,
) -> Result<(), WinProcError>
where
    F: FnMut(u32) -> Result<(), WinProcError>,
{
    let mut matched_any = false;
    for row in rows {
        if row.local_port == peer_port && (row.local_ip == peer_ip || row.local_ip.is_unspecified())
        {
            matched_any = true;
            verify_pid(row.owning_pid)?;
        }
    }
    if matched_any {
        Ok(())
    } else {
        Err(WinProcError::NotFound)
    }
}

/// Strictly validates a numeric Windows SID string matching `^S-1-[0-9]+(-[0-9]+)*$`.
#[allow(dead_code)]
pub(crate) fn validate_sid_string(sid: &str) -> Result<(), WinProcError> {
    const MAX_SID_STR_LEN: usize = 256;
    if sid.len() > MAX_SID_STR_LEN {
        return Err(WinProcError::InvalidSid("SID string too long".to_owned()));
    }
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return Err(WinProcError::InvalidSid(format!(
            "SID must start with 'S-1-': '{sid}'"
        )));
    };
    if rest.is_empty() {
        return Err(WinProcError::InvalidSid("SID missing authority".to_owned()));
    }
    for seg in rest.split('-') {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return Err(WinProcError::InvalidSid(format!(
                "SID contains invalid sub-authority segment: '{sid}'"
            )));
        }
    }
    Ok(())
}

/// Pure-Rust token isolation validator enforcing that a same-SID loopback peer is NOT running
/// inside an AppContainer (`is_app_container == 0`) and holds at least Medium Mandatory Integrity
/// Level (`integrity_rid >= 0x2000`).
pub fn validate_peer_token_isolation(
    pid: u32,
    is_app_container: u32,
    integrity_rid: u32,
) -> Result<(), WinProcError> {
    if is_app_container != 0 {
        return Err(WinProcError::AppContainerPeer { pid });
    }
    if integrity_rid < MIN_PEER_INTEGRITY_RID {
        return Err(WinProcError::LowIntegrityPeer {
            pid,
            rid: integrity_rid,
        });
    }
    Ok(())
}

/// Builds domain-separated Windows DPAPI additional entropy binding strictly the build channel
/// (`"prod"` or `"dev"`) and the canonical slot identifier (`slot_name`), deliberately excluding
/// `state_dir` so relocating a state directory does not break decryption while preventing
/// cross-channel and cross-slot ciphertext transplantation.
///
/// Wire layout:
/// `b"hogman-dpapi-v1\0" || (env_tag.len() as u32).to_be_bytes() || env_tag ||
///  (slot_name.len() as u32).to_be_bytes() || slot_name`
pub fn build_dpapi_entropy(env_tag: &str, slot_name: &str) -> Result<Vec<u8>, WinProcError> {
    if env_tag != "prod" && env_tag != "dev" {
        return Err(WinProcError::InvalidDpapiInput(format!(
            "unsupported DPAPI env_tag '{env_tag}' (expected 'prod' or 'dev')"
        )));
    }
    if slot_name.is_empty() || slot_name.len() > MAX_DPAPI_SLOT_NAME_BYTES {
        return Err(WinProcError::InvalidDpapiInput(format!(
            "invalid DPAPI slot_name length {} (expected 1..={MAX_DPAPI_SLOT_NAME_BYTES})",
            slot_name.len()
        )));
    }
    if !slot_name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(WinProcError::InvalidDpapiInput(
            "DPAPI slot_name contains disallowed characters (expected ASCII [A-Za-z0-9._-])"
                .to_owned(),
        ));
    }

    let total_len = DPAPI_ENTROPY_DOMAIN_PREFIX.len() + 4 + env_tag.len() + 4 + slot_name.len();
    if total_len > MAX_DPAPI_ENTROPY_BYTES {
        return Err(WinProcError::InvalidDpapiInput(format!(
            "DPAPI entropy length {total_len} exceeds limit {MAX_DPAPI_ENTROPY_BYTES}"
        )));
    }

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(DPAPI_ENTROPY_DOMAIN_PREFIX);
    out.extend_from_slice(&(env_tag.len() as u32).to_be_bytes());
    out.extend_from_slice(env_tag.as_bytes());
    out.extend_from_slice(&(slot_name.len() as u32).to_be_bytes());
    out.extend_from_slice(slot_name.as_bytes());
    Ok(out)
}

/// Minimum UTF-16 code-unit length at which non-canonical paths are rejected fail-closed
/// instead of bypassing Win32 path normalization with `\\?\`.
pub const WIN32_EXTENDED_PATH_THRESHOLD: usize = 248;

/// Returns `true` iff `unit` is a Win32 path-segment character that is disallowed for file/DACL
/// operations: NTFS Alternate Data Stream separator `:`, reserved Win32 filename punctuation
/// `<`, `>`, `"`, `|`, `?`, `*`, or ASCII control characters (`< 0x20` or `0x7F`).
fn is_disallowed_win32_segment_unit(unit: u16) -> bool {
    const COLON: u16 = b':' as u16;
    const LT: u16 = b'<' as u16;
    const GT: u16 = b'>' as u16;
    const QUOTE: u16 = b'"' as u16;
    const PIPE: u16 = b'|' as u16;
    const QUESTION: u16 = b'?' as u16;
    const STAR: u16 = b'*' as u16;
    unit < 0x20
        || unit == 0x7F
        || matches!(unit, COLON | LT | GT | QUOTE | PIPE | QUESTION | STAR)
}

/// Returns `true` iff a single Win32 path segment (UTF-16 units between `\`) is strictly
/// canonical: non-empty, contains no `/`, contains no disallowed Win32 segment characters
/// (`:`, `<`, `>`, `"`, `|`, `?`, `*`, ASCII control chars `< 0x20` / `0x7F`), is not `.` or
/// `..`, and does not end with `.` or `' '`.
fn is_valid_canonical_segment_u16(seg: &[u16]) -> bool {
    if seg.is_empty() {
        return false;
    }
    if seg.contains(&(b'/' as u16)) {
        return false;
    }
    if seg.iter().any(|&u| is_disallowed_win32_segment_unit(u)) {
        return false;
    }
    if seg == [b'.' as u16] || seg == [b'.' as u16, b'.' as u16] {
        return false;
    }
    let last = seg[seg.len() - 1];
    if last == b'.' as u16 || last == b' ' as u16 {
        return false;
    }
    true
}

fn is_ascii_alpha_u16(unit: u16) -> bool {
    (b'A' as u16..=b'Z' as u16).contains(&unit) || (b'a' as u16..=b'z' as u16).contains(&unit)
}

fn validate_canonical_segments_u16(rest: &[u16], min_segments: usize) -> bool {
    if rest.is_empty() {
        return min_segments == 0;
    }
    let mut count = 0usize;
    for seg in rest.split(|&u| u == b'\\' as u16) {
        if !is_valid_canonical_segment_u16(seg) {
            return false;
        }
        count += 1;
    }
    count >= min_segments
}

/// Pure-Rust UTF-16 Win32 extended-length (`\\?\` / `\\?\UNC\`) path validator and prefixer.
///
/// Security contract (`#6093`, `#6098`): `\\?\` disables Win32 path normalization, so this
/// function NEVER normalizes paths itself and ONLY prefixes paths that are ALREADY strictly
/// absolute and canonical (backslashes only, zero `/`, zero empty `\\` segments, zero `.` or
/// `..` segments, zero segments ending with `.` or `' '`, and zero disallowed segment
/// characters `:`, `<`, `>`, `"`, `|`, `?`, `*`, or ASCII control chars `< 0x20` / `0x7F`).
/// Win32 device namespace paths (`\\.\...` and slash variants), paths containing disallowed
/// segment characters (including NTFS Alternate Data Streams), non-canonical paths approaching
/// `MAX_PATH` (`>= 248` UTF-16 units), and malformed already-prefixed `\\?\` paths fail closed
/// with [`WinProcError::InvalidPath`].
pub(crate) fn prepare_win32_extended_path_units(units: &[u16]) -> Result<Vec<u16>, WinProcError> {
    if units.is_empty() {
        return Err(WinProcError::InvalidPath("empty path".to_owned()));
    }
    if units.contains(&0) {
        return Err(WinProcError::InvalidPath(
            "path contains interior NUL".to_owned(),
        ));
    }

    const BACKSLASH: u16 = b'\\' as u16;
    const SLASH: u16 = b'/' as u16;
    const COLON: u16 = b':' as u16;
    const QUESTION: u16 = b'?' as u16;
    const DOT: u16 = b'.' as u16;
    const VERBATIM_PREFIX: [u16; 4] = [BACKSLASH, BACKSLASH, QUESTION, BACKSLASH];
    const VERBATIM_UNC_PREFIX: [u16; 8] = [
        BACKSLASH,
        BACKSLASH,
        QUESTION,
        BACKSLASH,
        b'U' as u16,
        b'N' as u16,
        b'C' as u16,
        BACKSLASH,
    ];
    let is_sep = |u: u16| u == BACKSLASH || u == SLASH;

    // 1. Refuse Win32 device namespace paths (`\\.\...` and slash variants) for file/DACL ops.
    if units.len() >= 4 && is_sep(units[0]) && is_sep(units[1]) && units[2] == DOT && is_sep(units[3]) {
        return Err(WinProcError::InvalidPath(
            "refusing Win32 device path (`\\\\.\\`) for file/DACL operations".to_owned(),
        ));
    }

    // 2. Already prefixed with `\\?\`: validate strictly (Win32 normalization is off).
    if units.starts_with(&VERBATIM_PREFIX) {
        let valid = if units.starts_with(&VERBATIM_UNC_PREFIX) {
            validate_canonical_segments_u16(&units[8..], 2)
        } else {
            units.len() >= 7
                && is_ascii_alpha_u16(units[4])
                && units[5] == COLON
                && units[6] == BACKSLASH
                && validate_canonical_segments_u16(&units[7..], 0)
        };
        if !valid {
            return Err(WinProcError::InvalidPath(
                "refusing non-canonical Win32 extended path".to_owned(),
            ));
        }
        return Ok(units.to_vec());
    }

    // 3. Reject disallowed Win32 segment characters (NTFS ADS `:`, `<`, `>`, `"`, `|`, `?`, `*`,
    //    ASCII control chars `< 0x20` / `0x7F`) everywhere outside a leading `X:` drive specifier.
    let segment_tail = if units.len() >= 2 && is_ascii_alpha_u16(units[0]) && units[1] == COLON {
        &units[2..]
    } else {
        units
    };
    if segment_tail
        .iter()
        .any(|&u| is_disallowed_win32_segment_unit(u))
    {
        return Err(WinProcError::InvalidPath(
            "path contains disallowed Win32 filename or alternate data stream character".to_owned(),
        ));
    }

    // 4. Canonical drive-absolute path `X:\...` (or drive root `X:\`) -> prefix `\\?\`.
    if units.len() >= 3
        && is_ascii_alpha_u16(units[0])
        && units[1] == COLON
        && units[2] == BACKSLASH
        && validate_canonical_segments_u16(&units[3..], 0)
    {
        let mut out = Vec::with_capacity(VERBATIM_PREFIX.len() + units.len());
        out.extend_from_slice(&VERBATIM_PREFIX);
        out.extend_from_slice(units);
        return Ok(out);
    }

    // 5. Canonical UNC absolute path `\\server\share...` -> prefix `\\?\UNC\`.
    if units.len() >= 5
        && units[0] == BACKSLASH
        && units[1] == BACKSLASH
        && units[2] != BACKSLASH
        && validate_canonical_segments_u16(&units[2..], 2)
    {
        let mut out = Vec::with_capacity(VERBATIM_UNC_PREFIX.len() + (units.len() - 2));
        out.extend_from_slice(&VERBATIM_UNC_PREFIX);
        out.extend_from_slice(&units[2..]);
        return Ok(out);
    }

    // 6. Non-canonical or relative path: fail closed if approaching `MAX_PATH`; otherwise pass
    //    unprefixed so Win32's own short-path normalization remains active.
    if units.len() >= WIN32_EXTENDED_PATH_THRESHOLD {
        return Err(WinProcError::InvalidPath(format!(
            "refusing non-canonical Windows path of length {} (>= {WIN32_EXTENDED_PATH_THRESHOLD}) without Win32 normalization",
            units.len()
        )));
    }
    Ok(units.to_vec())
}

/// Validates and prefixes strictly canonical absolute Windows paths (`X:\...` -> `\\?\X:\...`,
/// `\\server\share...` -> `\\?\UNC\server\share...`) for `> MAX_PATH` Win32 calls without
/// normalizing non-canonical paths (`#6093`).
pub fn prepare_win32_extended_path(path_str: &str) -> Result<String, WinProcError> {
    let units: Vec<u16> = path_str.encode_utf16().collect();
    let prepared = prepare_win32_extended_path_units(&units)?;
    String::from_utf16(&prepared)
        .map_err(|_| WinProcError::InvalidPath("invalid UTF-16 path".to_owned()))
}

/// Builds a protected private DACL SDDL string granting `FA` (Full Control) strictly to
/// `current_sid`, `NT AUTHORITY\SYSTEM` (`S-1-5-18`), and `BUILTIN\Administrators`
/// (`S-1-5-32-544`), deduplicating when `current_sid` is already `S-1-5-18` or `S-1-5-32-544`.
///
/// Directories receive `OICI` inheritance flags (`D:P(A;OICI;FA;;;...)`); files receive no
/// inheritance flags (`D:P(A;;FA;;;...)`).
#[allow(dead_code)]
pub(crate) fn build_owner_only_dacl_sddl(
    current_sid: &str,
    is_dir: bool,
) -> Result<String, WinProcError> {
    validate_sid_string(current_sid)?;

    let flags = if is_dir { "OICI" } else { "" };
    let mut trustees: Vec<&str> = Vec::with_capacity(3);
    trustees.push(current_sid);
    for builtin in [SYSTEM_SID, BUILTIN_ADMINS_SID] {
        if !trustees.contains(&builtin) {
            trustees.push(builtin);
        }
    }

    let mut sddl = String::from("D:P");
    for trustee in trustees {
        sddl.push_str("(A;");
        sddl.push_str(flags);
        sddl.push_str(";FA;;;");
        sddl.push_str(trustee);
        sddl.push(')');
    }
    Ok(sddl)
}

#[cfg(windows)]
pub(crate) mod windows_impl {
    use std::ffi::c_void;
    use std::mem::{align_of, offset_of, size_of, zeroed};
    use std::net::IpAddr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsHandle, AsRawHandle};
    use std::path::Path;
    use std::ptr;
    use std::sync::OnceLock;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_DATA,
        ERROR_NOT_SUPPORTED, ERROR_SUCCESS, FALSE, GENERIC_WRITE, GetLastError, HANDLE,
        INVALID_HANDLE_VALUE, LocalFree, NO_ERROR, NTE_BAD_KEY_STATE,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP_STATE_ESTAB, MIB_TCP6ROW_OWNER_PID,
        MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID,
        MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
        SE_FILE_OBJECT, SetSecurityInfo,
    };
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };
    use windows_sys::Win32::Security::{
        ACL, CopySid, DACL_SECURITY_INFORMATION, EqualSid, GROUP_SECURITY_INFORMATION,
        GetLengthSid, GetSecurityDescriptorDacl, GetSidIdentifierAuthority, GetSidSubAuthority,
        GetSidSubAuthorityCount, GetTokenInformation, IsValidSid, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        SECURITY_MANDATORY_LABEL_AUTHORITY, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER,
        TokenIntegrityLevel, TokenIsAppContainer, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CREATE_ALWAYS, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FlushFileBuffers, GetDiskFreeSpaceExW,
        GetFileInformationByHandle, GetFinalPathNameByHandleW, OPEN_EXISTING, READ_CONTROL,
        VOLUME_NAME_DOS, WRITE_DAC, WriteFile,
    };
    use windows_sys::Win32::System::SystemServices::SECURITY_MANDATORY_MEDIUM_RID;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, OpenProcess, OpenProcessToken,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use zeroize::{Zeroize, Zeroizing};

    use super::{
        HEADROOM_BYTES, MAX_DPAPI_CIPHERTEXT_BYTES, MAX_DPAPI_ENTROPY_BYTES,
        MAX_DPAPI_PLAINTEXT_BYTES, MAX_TABLE_BYTES, MAX_TABLE_RETRIES, MAX_TOKEN_USER_BYTES,
        MAX_WIN32_EXTENDED_PATH_UNITS, MIB_TCP_STATE_ESTAB_VALUE, MIN_PEER_INTEGRITY_RID,
        MOTW_ZONE_IDENTIFIER_PAYLOAD, TcpRow, UdpRow, WinProcError, build_owner_only_dacl_sddl,
        decode_win32_ipv4, decode_win32_ipv6, decode_win32_port, match_tcp_peer_pid,
        normalize_peer_tuple, prepare_win32_extended_path_units, validate_peer_token_isolation,
        validate_sid_string, validate_table_len, verify_udp_peer_rows,
    };

    /// Win32 desired access mask for creating a brand-new private file and applying its
    /// protected DACL directly on the open handle without re-opening by path (`#6088`).
    pub const PRIVATE_NEW_FILE_ACCESS_MODE: u32 =
        FILE_GENERIC_WRITE | WRITE_DAC | READ_CONTROL | FILE_READ_ATTRIBUTES;

    // Compile-time invariants guaranteeing our 8-byte-aligned `Vec<u64>` backing buffer is
    // strictly valid and properly aligned for all 4 IP Helper table/row layouts on x86_64 & ARM64.
    const _: () = assert!(MIB_TCP_STATE_ESTAB as u32 == MIB_TCP_STATE_ESTAB_VALUE);
    const _: () = assert!(align_of::<MIB_TCPROW_OWNER_PID>() <= align_of::<u64>());
    const _: () = assert!(align_of::<MIB_TCP6ROW_OWNER_PID>() <= align_of::<u64>());
    const _: () = assert!(align_of::<MIB_UDPROW_OWNER_PID>() <= align_of::<u64>());
    const _: () = assert!(align_of::<MIB_UDP6ROW_OWNER_PID>() <= align_of::<u64>());
    const _: () = assert!(
        offset_of!(MIB_TCPTABLE_OWNER_PID, table) % align_of::<MIB_TCPROW_OWNER_PID>() == 0
    );
    const _: () = assert!(
        offset_of!(MIB_TCP6TABLE_OWNER_PID, table) % align_of::<MIB_TCP6ROW_OWNER_PID>() == 0
    );
    const _: () = assert!(
        offset_of!(MIB_UDPTABLE_OWNER_PID, table) % align_of::<MIB_UDPROW_OWNER_PID>() == 0
    );
    const _: () = assert!(
        offset_of!(MIB_UDP6TABLE_OWNER_PID, table) % align_of::<MIB_UDP6ROW_OWNER_PID>() == 0
    );
    const _: () = assert!(align_of::<TOKEN_USER>() <= align_of::<u64>());
    const _: () = assert!(align_of::<TOKEN_MANDATORY_LABEL>() <= align_of::<u64>());
    const _: () = assert!(SECURITY_MANDATORY_MEDIUM_RID as u32 == MIN_PEER_INTEGRITY_RID);

    /// RAII wrapper around an owned Win32 `HANDLE` that closes it on drop.
    pub(crate) struct OwnedHandle(HANDLE);

    impl OwnedHandle {
        pub(crate) fn new(raw: HANDLE) -> Option<Self> {
            if raw.is_null() || raw == INVALID_HANDLE_VALUE {
                None
            } else {
                Some(Self(raw))
            }
        }

        pub(crate) fn as_raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for OwnedHandle {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is a valid owned Win32 kernel handle (never null or
                // `INVALID_HANDLE_VALUE` / pseudo-handle) closed exactly once on drop.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    /// RAII wrapper around a Win32 `LocalAlloc`-allocated buffer freed via `LocalFree`.
    pub(crate) struct LocalAllocGuard(*mut c_void);

    impl LocalAllocGuard {
        pub(crate) fn new(ptr: *mut c_void) -> Option<Self> {
            if ptr.is_null() { None } else { Some(Self(ptr)) }
        }

        pub(crate) fn as_ptr(&self) -> *mut c_void {
            self.0
        }
    }

    impl Drop for LocalAllocGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by a Win32 API documented to return a
                // `LocalAlloc` buffer (`GetSecurityInfo`, `ConvertSidToStringSidW`,
                // `ConvertSecurityDescriptorToStringSecurityDescriptorW`, or
                // `ConvertStringSecurityDescriptorToSecurityDescriptorW`) and is freed once.
                unsafe {
                    let _ = LocalFree(self.0);
                }
            }
        }
    }

    /// RAII wrapper around a Win32 `LocalAlloc` byte buffer returned by `CryptProtectData` /
    /// `CryptUnprotectData` that scrubs the entire buffer with [`Zeroize::zeroize`] BEFORE
    /// releasing it via `LocalFree`.
    struct ZeroizingLocalAllocGuard {
        ptr: *mut u8,
        len: usize,
    }

    impl ZeroizingLocalAllocGuard {
        fn new(ptr: *mut u8, len: usize) -> Option<Self> {
            if ptr.is_null() {
                None
            } else {
                Some(Self { ptr, len })
            }
        }
    }

    impl Drop for ZeroizingLocalAllocGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                // SAFETY: `self.ptr` was allocated by `CryptProtectData` / `CryptUnprotectData`
                // with `self.len` writable bytes via `LocalAlloc`; we scrub all `self.len` bytes
                // before releasing the allocation exactly once via `LocalFree`.
                unsafe {
                    if self.len > 0 {
                        std::slice::from_raw_parts_mut(self.ptr, self.len).zeroize();
                    }
                    let _ = LocalFree(self.ptr.cast::<c_void>());
                }
            }
        }
    }

    /// 8-byte aligned, owned copy of a validated Windows SID (`Send + Sync` via `Vec<u64>`).
    struct OwnedSid(Vec<u64>);

    impl OwnedSid {
        #[allow(unsafe_code)]
        fn copy_from_psid(src: PSID) -> Result<Self, WinProcError> {
            if src.is_null() {
                return Err(WinProcError::InvalidSid("null PSID".to_owned()));
            }
            // SAFETY: `src` is a non-null pointer into a live kernel-populated `TOKEN_USER`
            // buffer; `IsValidSid` validates its header and sub-authority count.
            if unsafe { IsValidSid(src) } == 0 {
                return Err(WinProcError::InvalidSid(
                    "IsValidSid returned FALSE".to_owned(),
                ));
            }
            // SAFETY: `src` was just validated by `IsValidSid`.
            let sid_len = unsafe { GetLengthSid(src) } as usize;
            if sid_len == 0 || sid_len > MAX_TOKEN_USER_BYTES {
                return Err(WinProcError::InvalidSid(format!(
                    "unexpected SID length {sid_len}"
                )));
            }
            let words = sid_len.div_ceil(size_of::<u64>());
            let mut buf = vec![0u64; words];
            let dst = buf.as_mut_ptr().cast::<c_void>();
            // SAFETY: `dst` points to `words * 8 >= sid_len` writable bytes aligned to 8 bytes,
            // and `src` is a valid SID of exact length `sid_len`.
            let copied = unsafe { CopySid(sid_len as u32, dst, src) };
            if copied == 0 {
                // SAFETY: `GetLastError` reads thread-local Win32 error state.
                let code = unsafe { GetLastError() };
                return Err(WinProcError::Win32Error {
                    call: "CopySid",
                    code,
                });
            }
            // SAFETY: `dst` holds the freshly copied SID bytes.
            if unsafe { IsValidSid(dst) } == 0 {
                return Err(WinProcError::InvalidSid(
                    "copied SID failed IsValidSid".to_owned(),
                ));
            }
            Ok(Self(buf))
        }

        fn as_psid(&self) -> PSID {
            self.0.as_ptr() as PSID
        }
    }

    struct CurrentUserIdentity {
        sid: OwnedSid,
        sid_string: String,
    }

    static CURRENT_USER: OnceLock<CurrentUserIdentity> = OnceLock::new();

    #[allow(unsafe_code)]
    fn query_token_user_buffer(token: &OwnedHandle) -> Result<Vec<u64>, WinProcError> {
        let mut needed: u32 = 0;
        // SAFETY: Sizing query with null buffer and length `0` is documented for
        // `GetTokenInformation`; Windows writes the required byte length to `needed`.
        let probe_ok = unsafe {
            GetTokenInformation(token.as_raw(), TokenUser, ptr::null_mut(), 0, &mut needed)
        };
        if probe_ok != 0 {
            return Err(WinProcError::Win32Error {
                call: "GetTokenInformation(probe)",
                code: 0,
            });
        }
        // SAFETY: `GetLastError` reads thread-local Win32 error state immediately after failure.
        let probe_err = unsafe { GetLastError() };
        if probe_err != ERROR_INSUFFICIENT_BUFFER {
            return Err(map_win32_error("GetTokenInformation", probe_err, None));
        }

        let needed_usize = needed as usize;
        if needed_usize < size_of::<TOKEN_USER>() || needed_usize > MAX_TOKEN_USER_BYTES {
            return Err(WinProcError::InvalidSid(format!(
                "TokenUser buffer size {needed_usize} out of bounds"
            )));
        }

        let words = needed_usize.div_ceil(size_of::<u64>());
        let buf_bytes = words * size_of::<u64>();
        let mut buf = vec![0u64; words];
        let mut returned: u32 = 0;
        // SAFETY: `buf.as_mut_ptr()` points to `buf_bytes` writable 8-byte-aligned bytes
        // (`align_of::<TOKEN_USER>() <= 8`), and `buf_bytes >= needed_usize`.
        let ok = unsafe {
            GetTokenInformation(
                token.as_raw(),
                TokenUser,
                buf.as_mut_ptr().cast::<c_void>(),
                buf_bytes as u32,
                &mut returned,
            )
        };
        if ok == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(map_win32_error("GetTokenInformation", code, None));
        }
        let ret_usize = returned as usize;
        if ret_usize < size_of::<TOKEN_USER>() || ret_usize > buf_bytes {
            return Err(WinProcError::InvalidSid(format!(
                "GetTokenInformation returned invalid byte count {ret_usize}"
            )));
        }
        Ok(buf)
    }

    #[allow(unsafe_code)]
    fn extract_token_user_psid(buf: &[u64]) -> Result<PSID, WinProcError> {
        if std::mem::size_of_val(buf) < size_of::<TOKEN_USER>() {
            return Err(WinProcError::InvalidSid(
                "short TokenUser buffer".to_owned(),
            ));
        }
        // SAFETY: `buf` is 8-byte aligned (`align_of::<TOKEN_USER>() <= 8`), at least
        // `size_of::<TOKEN_USER>()` bytes long, and initialized by `GetTokenInformation`.
        let token_user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
        let psid = token_user.User.Sid;
        if psid.is_null() {
            return Err(WinProcError::InvalidSid(
                "TokenUser contained null SID".to_owned(),
            ));
        }
        // SAFETY: `psid` is a non-null pointer owned inside `buf`, which remains live.
        if unsafe { IsValidSid(psid) } == 0 {
            return Err(WinProcError::InvalidSid(
                "TokenUser SID failed IsValidSid".to_owned(),
            ));
        }
        Ok(psid)
    }

    #[allow(unsafe_code)]
    fn sid_to_validated_string(sid: &OwnedSid) -> Result<String, WinProcError> {
        const MAX_WIDE_UNITS: usize = 256;
        let mut wide_ptr: *mut u16 = ptr::null_mut();
        // SAFETY: `sid.as_psid()` is a validated owned SID; `ConvertSidToStringSidW`
        // allocates a NUL-terminated UTF-16 string via `LocalAlloc` stored into `wide_ptr`.
        let ok = unsafe { ConvertSidToStringSidW(sid.as_psid(), &mut wide_ptr) };
        if ok == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(WinProcError::Win32Error {
                call: "ConvertSidToStringSidW",
                code,
            });
        }
        let guard = LocalAllocGuard::new(wide_ptr.cast::<c_void>()).ok_or_else(|| {
            WinProcError::InvalidSid("ConvertSidToStringSidW returned null pointer".to_owned())
        })?;

        let mut units = Vec::with_capacity(64);
        let ptr_u16 = guard.as_ptr().cast::<u16>();
        for idx in 0..MAX_WIDE_UNITS {
            // SAFETY: `ConvertSidToStringSidW` returned a valid NUL-terminated UTF-16 buffer;
            // we stop strictly at the first `0u16` or `MAX_WIDE_UNITS`.
            let ch = unsafe { *ptr_u16.add(idx) };
            if ch == 0 {
                let s = String::from_utf16(&units).map_err(|_| {
                    WinProcError::InvalidSid(
                        "invalid UTF-16 from ConvertSidToStringSidW".to_owned(),
                    )
                })?;
                validate_sid_string(&s)?;
                return Ok(s);
            }
            units.push(ch);
        }
        Err(WinProcError::InvalidSid(
            "ConvertSidToStringSidW output exceeded maximum length".to_owned(),
        ))
    }

    #[allow(unsafe_code)]
    fn query_current_user_identity() -> Result<CurrentUserIdentity, WinProcError> {
        let mut token_raw: HANDLE = ptr::null_mut();
        // SAFETY: `GetCurrentProcess()` returns the current-process pseudo-handle (never closed);
        // `OpenProcessToken` writes a real token handle to `token_raw` on success.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_raw) };
        if ok == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(map_win32_error("OpenProcessToken", code, None));
        }
        let token = OwnedHandle::new(token_raw).ok_or(WinProcError::Win32Error {
            call: "OpenProcessToken",
            code: 0,
        })?;
        let buf = query_token_user_buffer(&token)?;
        let psid = extract_token_user_psid(&buf)?;
        let sid = OwnedSid::copy_from_psid(psid)?;
        let sid_string = sid_to_validated_string(&sid)?;
        Ok(CurrentUserIdentity { sid, sid_string })
    }

    fn current_user_identity() -> Result<&'static CurrentUserIdentity, WinProcError> {
        if let Some(id) = CURRENT_USER.get() {
            return Ok(id);
        }
        let computed = query_current_user_identity()?;
        let _ = CURRENT_USER.set(computed);
        CURRENT_USER.get().ok_or(WinProcError::Win32Error {
            call: "current_user_identity",
            code: 0,
        })
    }

    pub(crate) fn map_win32_error(
        call: &'static str,
        code: u32,
        pid: Option<u32>,
    ) -> WinProcError {
        if code == ERROR_ACCESS_DENIED {
            WinProcError::AccessDenied { call, pid }
        } else {
            WinProcError::Win32Error { call, code }
        }
    }

    /// Returns the current process's validated numeric user SID string (`S-1-...`), cached in
    /// a process-wide [`OnceLock`].
    pub fn current_user_sid_string() -> Result<&'static str, WinProcError> {
        Ok(current_user_identity()?.sid_string.as_str())
    }

    #[allow(unsafe_code)]
    fn query_token_is_app_container(token: &OwnedHandle) -> Result<u32, WinProcError> {
        let mut is_app_container: u32 = 0;
        let mut returned: u32 = 0;
        // SAFETY: `token.as_raw()` is a valid `TOKEN_QUERY` handle and `&mut is_app_container`
        // provides a writable 4-byte `u32` buffer matching `TokenIsAppContainer`.
        let ok = unsafe {
            GetTokenInformation(
                token.as_raw(),
                TokenIsAppContainer,
                (&mut is_app_container as *mut u32).cast::<c_void>(),
                size_of::<u32>() as u32,
                &mut returned,
            )
        };
        if ok == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(map_win32_error(
                "GetTokenInformation(TokenIsAppContainer)",
                code,
                None,
            ));
        }
        if returned as usize != size_of::<u32>() {
            return Err(WinProcError::InvalidSid(format!(
                "GetTokenInformation(TokenIsAppContainer) returned unexpected byte count {returned}"
            )));
        }
        Ok(is_app_container)
    }

    #[allow(unsafe_code)]
    fn query_token_integrity_rid(token: &OwnedHandle) -> Result<u32, WinProcError> {
        let mut needed: u32 = 0;
        // SAFETY: Sizing query with null buffer and length `0` is documented for
        // `GetTokenInformation(TokenIntegrityLevel)`; Windows writes the required size to `needed`.
        let probe_ok = unsafe {
            GetTokenInformation(
                token.as_raw(),
                TokenIntegrityLevel,
                ptr::null_mut(),
                0,
                &mut needed,
            )
        };
        if probe_ok != 0 {
            return Err(WinProcError::Win32Error {
                call: "GetTokenInformation(TokenIntegrityLevel,probe)",
                code: 0,
            });
        }
        // SAFETY: `GetLastError` reads thread-local Win32 error state immediately after failure.
        let probe_err = unsafe { GetLastError() };
        if probe_err != ERROR_INSUFFICIENT_BUFFER {
            return Err(map_win32_error(
                "GetTokenInformation(TokenIntegrityLevel)",
                probe_err,
                None,
            ));
        }

        let needed_usize = needed as usize;
        if needed_usize < size_of::<TOKEN_MANDATORY_LABEL>() || needed_usize > MAX_TOKEN_USER_BYTES
        {
            return Err(WinProcError::InvalidSid(format!(
                "TokenIntegrityLevel buffer size {needed_usize} out of bounds"
            )));
        }

        let words = needed_usize.div_ceil(size_of::<u64>());
        let buf_bytes = words * size_of::<u64>();
        let mut buf = vec![0u64; words];
        let mut returned: u32 = 0;
        // SAFETY: `buf.as_mut_ptr()` points to `buf_bytes` writable 8-byte-aligned bytes
        // (`align_of::<TOKEN_MANDATORY_LABEL>() <= 8`), and `buf_bytes >= needed_usize`.
        let ok = unsafe {
            GetTokenInformation(
                token.as_raw(),
                TokenIntegrityLevel,
                buf.as_mut_ptr().cast::<c_void>(),
                buf_bytes as u32,
                &mut returned,
            )
        };
        if ok == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(map_win32_error(
                "GetTokenInformation(TokenIntegrityLevel)",
                code,
                None,
            ));
        }
        let ret_usize = returned as usize;
        if ret_usize < size_of::<TOKEN_MANDATORY_LABEL>() || ret_usize > buf_bytes {
            return Err(WinProcError::InvalidSid(format!(
                "GetTokenInformation(TokenIntegrityLevel) returned invalid byte count {ret_usize}"
            )));
        }

        // SAFETY: `buf` is 8-byte aligned (`align_of::<TOKEN_MANDATORY_LABEL>() <= 8`), at least
        // `size_of::<TOKEN_MANDATORY_LABEL>()` bytes long, and initialized by `GetTokenInformation`.
        let label = unsafe { &*buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>() };
        let psid = label.Label.Sid;
        if psid.is_null() {
            return Err(WinProcError::InvalidSid(
                "TokenIntegrityLevel contained null SID".to_owned(),
            ));
        }
        // SAFETY: `psid` is a non-null pointer owned inside live `buf`.
        if unsafe { IsValidSid(psid) } == 0 {
            return Err(WinProcError::InvalidSid(
                "TokenIntegrityLevel SID failed IsValidSid".to_owned(),
            ));
        }
        // SAFETY: `psid` was just validated by `IsValidSid` and remains live inside `buf`.
        let auth_ptr = unsafe { GetSidIdentifierAuthority(psid) };
        if auth_ptr.is_null() {
            return Err(WinProcError::InvalidSid(
                "GetSidIdentifierAuthority returned null".to_owned(),
            ));
        }
        // SAFETY: `auth_ptr` is non-null and points into the validated SID inside `buf`.
        let auth = unsafe { *auth_ptr };
        if auth.Value != SECURITY_MANDATORY_LABEL_AUTHORITY.Value {
            return Err(WinProcError::InvalidSid(
                "TokenIntegrityLevel SID does not carry SECURITY_MANDATORY_LABEL_AUTHORITY"
                    .to_owned(),
            ));
        }
        // SAFETY: `psid` was validated by `IsValidSid`.
        let count_ptr = unsafe { GetSidSubAuthorityCount(psid) };
        if count_ptr.is_null() {
            return Err(WinProcError::InvalidSid(
                "GetSidSubAuthorityCount returned null".to_owned(),
            ));
        }
        // SAFETY: `count_ptr` is non-null and points into the validated SID inside `buf`.
        let count = unsafe { *count_ptr };
        if count < 1 {
            return Err(WinProcError::InvalidSid(
                "TokenIntegrityLevel SID has zero sub-authorities".to_owned(),
            ));
        }
        // SAFETY: `count >= 1`, so `u32::from(count - 1)` is strictly in bounds for `psid`.
        let rid_ptr = unsafe { GetSidSubAuthority(psid, u32::from(count - 1)) };
        if rid_ptr.is_null() {
            return Err(WinProcError::InvalidSid(
                "GetSidSubAuthority returned null".to_owned(),
            ));
        }
        // SAFETY: `rid_ptr` is non-null and points to the final sub-authority `u32` inside `buf`.
        Ok(unsafe { *rid_ptr })
    }

    fn verify_token_isolation(token: &OwnedHandle, pid: u32) -> Result<(), WinProcError> {
        let is_app_container = query_token_is_app_container(token)?;
        let integrity_rid = query_token_integrity_rid(token)?;
        validate_peer_token_isolation(pid, is_app_container, integrity_rid)
    }

    /// Verifies that `pid` belongs to the exact same Windows user SID as the current process,
    /// is NOT running inside an AppContainer sandbox (`TokenIsAppContainer == 0`), and holds at
    /// least Medium Mandatory Integrity Level (`RID >= 0x2000`), failing closed on `pid == 0`,
    /// `ERROR_ACCESS_DENIED`, dead PIDs, invalid SIDs, AppContainer/low-IL tokens, or SID
    /// mismatch.
    #[allow(unsafe_code)]
    pub fn verify_pid_matches_current_user(pid: u32) -> Result<(), WinProcError> {
        if pid == 0 {
            return Err(WinProcError::PidMismatch { pid: 0 });
        }
        // SAFETY: `GetCurrentProcessId` takes no parameters and never fails.
        if pid == unsafe { GetCurrentProcessId() } {
            return Ok(());
        }

        // Open the peer process immediately to minimize PID-reuse races.
        // SAFETY: `OpenProcess` takes only plain integer flags and a PID.
        let proc_raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
        let proc_handle = match OwnedHandle::new(proc_raw) {
            Some(h) => h,
            None => {
                // SAFETY: `GetLastError` reads thread-local Win32 error state.
                let code = unsafe { GetLastError() };
                return Err(map_win32_error("OpenProcess", code, Some(pid)));
            }
        };

        let mut tok_raw: HANDLE = ptr::null_mut();
        // SAFETY: `proc_handle.as_raw()` is a live handle opened with
        // `PROCESS_QUERY_LIMITED_INFORMATION`, which permits `OpenProcessToken(..., TOKEN_QUERY)`.
        let tok_ok = unsafe { OpenProcessToken(proc_handle.as_raw(), TOKEN_QUERY, &mut tok_raw) };
        if tok_ok == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(map_win32_error("OpenProcessToken", code, Some(pid)));
        }
        let tok_handle = OwnedHandle::new(tok_raw).ok_or(WinProcError::Win32Error {
            call: "OpenProcessToken",
            code: 0,
        })?;

        let buf = query_token_user_buffer(&tok_handle)?;
        let peer_sid = extract_token_user_psid(&buf)?;
        let current = current_user_identity()?;

        // SAFETY: Both `peer_sid` (backed by live `buf`) and `current.sid.as_psid()` (static
        // `OnceLock` copy) were validated by `IsValidSid`.
        let equal = unsafe { EqualSid(peer_sid, current.sid.as_psid()) };
        if equal == 0 {
            return Err(WinProcError::PidMismatch { pid });
        }
        verify_token_isolation(&tok_handle, pid)?;
        Ok(())
    }

    /// Bounded, 8-byte-aligned IP Helper table fetch (`Vec<u64>` backing buffer, never `Vec<u8>`).
    fn fetch_ip_helper_table<F>(
        call: &'static str,
        tolerate_unsupported: bool,
        mut query: F,
    ) -> Result<Option<(Vec<u64>, usize)>, WinProcError>
    where
        F: FnMut(*mut c_void, *mut u32) -> u32,
    {
        let mut needed: u32 = 0;
        let probe_rc = query(ptr::null_mut(), &mut needed);
        match probe_rc {
            NO_ERROR | ERROR_NO_DATA => return Ok(None),
            ERROR_INSUFFICIENT_BUFFER => {}
            ERROR_NOT_SUPPORTED if tolerate_unsupported => return Ok(None),
            code => return Err(WinProcError::Win32Error { call, code }),
        }

        for _ in 0..MAX_TABLE_RETRIES {
            let needed_usize = needed as usize;
            if needed_usize > MAX_TABLE_BYTES {
                return Err(WinProcError::TableTooLarge {
                    requested_bytes: needed_usize,
                });
            }
            let target_bytes = needed_usize
                .saturating_add(HEADROOM_BYTES)
                .min(MAX_TABLE_BYTES)
                .max(size_of::<u64>());
            let words = target_bytes.div_ceil(size_of::<u64>());
            let buf_bytes = words * size_of::<u64>();
            if buf_bytes > MAX_TABLE_BYTES {
                return Err(WinProcError::TableTooLarge {
                    requested_bytes: buf_bytes,
                });
            }

            let mut buf = vec![0u64; words];
            let mut size_arg = buf_bytes as u32;
            let rc = query(buf.as_mut_ptr().cast::<c_void>(), &mut size_arg);
            match rc {
                NO_ERROR => return Ok(Some((buf, buf_bytes))),
                ERROR_NO_DATA => return Ok(None),
                ERROR_INSUFFICIENT_BUFFER => {
                    needed = size_arg;
                }
                ERROR_NOT_SUPPORTED if tolerate_unsupported => return Ok(None),
                code => return Err(WinProcError::Win32Error { call, code }),
            }
        }

        Err(WinProcError::TableUnstable {
            retries: MAX_TABLE_RETRIES,
        })
    }

    #[allow(unsafe_code)]
    fn decode_table_rows<Row, T, F>(
        buf: &[u64],
        buf_bytes: usize,
        table_offset: usize,
        call: &'static str,
        mut map_row: F,
        out: &mut Vec<T>,
    ) -> Result<(), WinProcError>
    where
        F: FnMut(&Row) -> T,
    {
        if buf_bytes < size_of::<u32>() || std::mem::size_of_val(buf) < buf_bytes {
            return Err(WinProcError::TruncatedTable { call });
        }
        let base = buf.as_ptr().cast::<u8>();
        // SAFETY: `buf` is 8-byte aligned (`>= align_of::<u32>()`) and holds at least 4 bytes.
        let num_entries = unsafe { ptr::read(base.cast::<u32>()) };
        let count =
            validate_table_len(table_offset, size_of::<Row>(), num_entries, buf_bytes, call)?;
        if count == 0 {
            return Ok(());
        }
        // SAFETY: `validate_table_len` proved `table_offset + count * size_of::<Row>() <= buf_bytes`,
        // `buf` is 8-byte aligned, and compile-time assertions guarantee `align_of::<Row>() <= 8`
        // and `table_offset % align_of::<Row>() == 0`. All IP Helper row fields are plain POD
        // integers/byte arrays initialized by the kernel or zero-initialization.
        let rows = unsafe {
            let rows_ptr = base.add(table_offset).cast::<Row>();
            std::slice::from_raw_parts(rows_ptr, count)
        };
        out.reserve(count);
        for row in rows {
            out.push(map_row(row));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn fetch_tcp_v4_rows(out: &mut Vec<TcpRow>) -> Result<(), WinProcError> {
        let Some((buf, buf_bytes)) =
            fetch_ip_helper_table("GetExtendedTcpTable(AF_INET)", false, |ptr, size| {
                // SAFETY: `ptr` is either null with `*size == 0` (sizing query) or points to
                // `*size` writable 8-byte-aligned bytes.
                unsafe {
                    GetExtendedTcpTable(
                        ptr,
                        size,
                        FALSE,
                        u32::from(AF_INET),
                        TCP_TABLE_OWNER_PID_ALL,
                        0,
                    )
                }
            })?
        else {
            return Ok(());
        };
        decode_table_rows::<MIB_TCPROW_OWNER_PID, _, _>(
            &buf,
            buf_bytes,
            offset_of!(MIB_TCPTABLE_OWNER_PID, table),
            "GetExtendedTcpTable(AF_INET)",
            |row| TcpRow {
                state: row.dwState,
                local_ip: IpAddr::V4(decode_win32_ipv4(row.dwLocalAddr)),
                local_port: decode_win32_port(row.dwLocalPort),
                remote_ip: IpAddr::V4(decode_win32_ipv4(row.dwRemoteAddr)),
                remote_port: decode_win32_port(row.dwRemotePort),
                owning_pid: row.dwOwningPid,
            },
            out,
        )
    }

    #[allow(unsafe_code)]
    fn fetch_tcp_v6_rows(
        tolerate_unsupported: bool,
        out: &mut Vec<TcpRow>,
    ) -> Result<(), WinProcError> {
        let Some((buf, buf_bytes)) = fetch_ip_helper_table(
            "GetExtendedTcpTable(AF_INET6)",
            tolerate_unsupported,
            |ptr, size| {
                // SAFETY: `ptr` is either null with `*size == 0` or points to `*size` writable
                // 8-byte-aligned bytes.
                unsafe {
                    GetExtendedTcpTable(
                        ptr,
                        size,
                        FALSE,
                        u32::from(AF_INET6),
                        TCP_TABLE_OWNER_PID_ALL,
                        0,
                    )
                }
            },
        )?
        else {
            return Ok(());
        };
        decode_table_rows::<MIB_TCP6ROW_OWNER_PID, _, _>(
            &buf,
            buf_bytes,
            offset_of!(MIB_TCP6TABLE_OWNER_PID, table),
            "GetExtendedTcpTable(AF_INET6)",
            |row| TcpRow {
                state: row.dwState,
                local_ip: decode_win32_ipv6(row.ucLocalAddr),
                local_port: decode_win32_port(row.dwLocalPort),
                remote_ip: decode_win32_ipv6(row.ucRemoteAddr),
                remote_port: decode_win32_port(row.dwRemotePort),
                owning_pid: row.dwOwningPid,
            },
            out,
        )
    }

    #[allow(unsafe_code)]
    fn fetch_udp_v4_rows(out: &mut Vec<UdpRow>) -> Result<(), WinProcError> {
        let Some((buf, buf_bytes)) =
            fetch_ip_helper_table("GetExtendedUdpTable(AF_INET)", false, |ptr, size| {
                // SAFETY: `ptr` is either null with `*size == 0` or points to `*size` writable
                // 8-byte-aligned bytes.
                unsafe {
                    GetExtendedUdpTable(
                        ptr,
                        size,
                        FALSE,
                        u32::from(AF_INET),
                        UDP_TABLE_OWNER_PID,
                        0,
                    )
                }
            })?
        else {
            return Ok(());
        };
        decode_table_rows::<MIB_UDPROW_OWNER_PID, _, _>(
            &buf,
            buf_bytes,
            offset_of!(MIB_UDPTABLE_OWNER_PID, table),
            "GetExtendedUdpTable(AF_INET)",
            |row| UdpRow {
                local_ip: IpAddr::V4(decode_win32_ipv4(row.dwLocalAddr)),
                local_port: decode_win32_port(row.dwLocalPort),
                owning_pid: row.dwOwningPid,
            },
            out,
        )
    }

    #[allow(unsafe_code)]
    fn fetch_udp_v6_rows(
        tolerate_unsupported: bool,
        out: &mut Vec<UdpRow>,
    ) -> Result<(), WinProcError> {
        let Some((buf, buf_bytes)) = fetch_ip_helper_table(
            "GetExtendedUdpTable(AF_INET6)",
            tolerate_unsupported,
            |ptr, size| {
                // SAFETY: `ptr` is either null with `*size == 0` or points to `*size` writable
                // 8-byte-aligned bytes.
                unsafe {
                    GetExtendedUdpTable(
                        ptr,
                        size,
                        FALSE,
                        u32::from(AF_INET6),
                        UDP_TABLE_OWNER_PID,
                        0,
                    )
                }
            },
        )?
        else {
            return Ok(());
        };
        decode_table_rows::<MIB_UDP6ROW_OWNER_PID, _, _>(
            &buf,
            buf_bytes,
            offset_of!(MIB_UDP6TABLE_OWNER_PID, table),
            "GetExtendedUdpTable(AF_INET6)",
            |row| UdpRow {
                local_ip: decode_win32_ipv6(row.ucLocalAddr),
                local_port: decode_win32_port(row.dwLocalPort),
                owning_pid: row.dwOwningPid,
            },
            out,
        )
    }

    /// Verifies via `GetExtendedTcpTable` + process-token SID comparison that a single
    /// `ESTABLISHED` client TCP socket matching `(local == peer_ip:peer_port, remote ==
    /// server_ip:server_port)` belongs strictly to the current Windows user SID.
    ///
    /// Fails closed on zero matches, ambiguous duplicate matches (`>= 2`), PID `0`,
    /// `ERROR_ACCESS_DENIED`, dead PIDs, or SID mismatch.
    pub fn verify_same_user_tcp_peer(
        peer_ip: IpAddr,
        peer_port: u16,
        server_ip: IpAddr,
        server_port: u16,
    ) -> Result<(), WinProcError> {
        let (peer_ip, peer_port, server_ip, server_port) =
            normalize_peer_tuple(peer_ip, peer_port, server_ip, server_port)?;

        let mut rows = Vec::new();
        if peer_ip.is_ipv4() {
            fetch_tcp_v4_rows(&mut rows)?;
            // Secondary AF_INET6 lookup for dual-stack IPv4-mapped clients; tolerate
            // ERROR_NOT_SUPPORTED only here when IPv6 is disabled on the host.
            fetch_tcp_v6_rows(true, &mut rows)?;
        } else {
            fetch_tcp_v6_rows(false, &mut rows)?;
        }

        let matched_pid = match_tcp_peer_pid(&rows, peer_ip, peer_port, server_ip, server_port)?;
        verify_pid_matches_current_user(matched_pid)
    }

    /// Verifies via `GetExtendedUdpTable` + process-token SID comparison that at least one
    /// local UDP socket is bound to `(peer_ip | wildcard, peer_port)` and that **every**
    /// matching socket's owning PID belongs strictly to the current Windows user SID.
    ///
    /// Note: Windows `MIB_UDPROW_OWNER_PID` and `MIB_UDP6ROW_OWNER_PID` do not expose a
    /// remote endpoint, so per-datagram UDP verification is weaker than TCP's exact 4-tuple
    /// check. Checking **every** matching row (including wildcard `0.0.0.0` / `::` binds)
    /// defeats multi-user `SO_REUSEADDR` / wildcard hijacks by failing closed on any
    /// foreign, inaccessible, or dead owning PID.
    pub fn verify_same_user_udp_peer(
        server_ip: IpAddr,
        server_port: u16,
        peer_ip: IpAddr,
        peer_port: u16,
    ) -> Result<(), WinProcError> {
        let (_server_ip, _server_port, peer_ip, peer_port) =
            normalize_peer_tuple(server_ip, server_port, peer_ip, peer_port)?;

        let mut rows = Vec::new();
        if peer_ip.is_ipv4() {
            fetch_udp_v4_rows(&mut rows)?;
            // Secondary AF_INET6 lookup for dual-stack `::` / IPv4-mapped senders; tolerate
            // ERROR_NOT_SUPPORTED only here when IPv6 is disabled on the host.
            fetch_udp_v6_rows(true, &mut rows)?;
        } else {
            fetch_udp_v6_rows(false, &mut rows)?;
        }

        verify_udp_peer_rows(&rows, peer_ip, peer_port, verify_pid_matches_current_user)
    }

    fn encode_wide_path(path: &Path) -> Result<Vec<u16>, WinProcError> {
        let os = path.as_os_str();
        if os.is_empty() {
            return Err(WinProcError::InvalidPath("empty path".to_owned()));
        }
        let raw_units: Vec<u16> = os.encode_wide().collect();
        let mut wide = prepare_win32_extended_path_units(&raw_units)?;
        wide.push(0);
        Ok(wide)
    }

    /// Queries `GetFileInformationByHandle` on an open handle, rejecting reparse points when
    /// `reject_reparse_point` is true and returning `is_dir`.
    #[allow(unsafe_code)]
    fn inspect_handle_no_reparse(
        handle: HANDLE,
        reject_reparse_point: bool,
        path_hint: Option<&Path>,
    ) -> Result<bool, WinProcError> {
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a POD struct of integers and `FILETIME`s.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
        // SAFETY: `handle` is a live handle opened with `FILE_READ_ATTRIBUTES`, and
        // `&mut info` points to a valid writable `BY_HANDLE_FILE_INFORMATION`.
        let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
        if ok == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(map_win32_error("GetFileInformationByHandle", code, None));
        }
        if reject_reparse_point && (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            let label = path_hint
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "<open file handle>".to_owned());
            return Err(WinProcError::ReparsePoint(label));
        }
        Ok((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
    }

    /// Opens an existing file or directory handle without traversing reparse points, sharing
    /// read/write/delete access so concurrently held lockfiles (e.g. `.state.lock`,
    /// `daemon.lock`) coexist cleanly. Returns `(handle, is_dir)` derived atomically from
    /// the same handle via `GetFileInformationByHandle`.
    #[allow(unsafe_code)]
    fn open_handle_no_follow(
        path: &Path,
        desired_access: u32,
        reject_reparse_point: bool,
    ) -> Result<(OwnedHandle, bool), WinProcError> {
        let wide = encode_wide_path(path)?;
        let share_mode = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;

        // SAFETY: `wide` is NUL-terminated UTF-16 valid for the call; security attributes and
        // template file pointers are null.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                desired_access,
                share_mode,
                ptr::null(),
                OPEN_EXISTING,
                flags,
                ptr::null_mut(),
            )
        };
        let handle = match OwnedHandle::new(raw) {
            Some(h) => h,
            None => {
                // SAFETY: `GetLastError` reads thread-local Win32 error state.
                let code = unsafe { GetLastError() };
                return Err(map_win32_error("CreateFileW", code, None));
            }
        };

        let is_dir = inspect_handle_no_reparse(handle.as_raw(), reject_reparse_point, Some(path))?;
        Ok((handle, is_dir))
    }

    /// Reads the Windows Security Descriptor (`O:`, `G:`, `D:` — never `SACL`) of `path`
    /// directly via handle-based `GetSecurityInfo` and formats it as an SDDL string.
    #[allow(unsafe_code)]
    pub fn read_path_sddl(path: &Path, reject_reparse_point: bool) -> Result<String, WinProcError> {
        let (handle, _is_dir) = open_handle_no_follow(
            path,
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            reject_reparse_point,
        )?;
        let sec_info =
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;

        let mut sd_raw: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `handle.as_raw()` is a live handle with `READ_CONTROL`; `GetSecurityInfo`
        // allocates a self-relative security descriptor via `LocalAlloc` stored into `sd_raw`.
        let rc = unsafe {
            GetSecurityInfo(
                handle.as_raw(),
                SE_FILE_OBJECT,
                sec_info,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sd_raw,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(map_win32_error("GetSecurityInfo", rc, None));
        }
        let sd_guard = LocalAllocGuard::new(sd_raw).ok_or(WinProcError::Win32Error {
            call: "GetSecurityInfo",
            code: 0,
        })?;

        let mut sddl_ptr: *mut u16 = ptr::null_mut();
        let mut sddl_len: u32 = 0;
        // SAFETY: `sd_guard.as_ptr()` is a valid security descriptor from `GetSecurityInfo`;
        // `ConvertSecurityDescriptorToStringSecurityDescriptorW` allocates a `LocalAlloc`
        // NUL-terminated UTF-16 string in `sddl_ptr` with character length in `sddl_len`.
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
                call: "ConvertSecurityDescriptorToStringSecurityDescriptorW",
                code,
            });
        }
        let sddl_guard =
            LocalAllocGuard::new(sddl_ptr.cast::<c_void>()).ok_or(WinProcError::Win32Error {
                call: "ConvertSecurityDescriptorToStringSecurityDescriptorW",
                code: 0,
            })?;

        let raw_len = sddl_len as usize;
        // SAFETY: `sddl_guard.as_ptr()` points to at least `raw_len` initialized `u16` code
        // units written by `ConvertSecurityDescriptorToStringSecurityDescriptorW`.
        let units =
            unsafe { std::slice::from_raw_parts(sddl_guard.as_ptr().cast::<u16>(), raw_len) };
        let trimmed = units.split(|&c| c == 0).next().unwrap_or(&[]);
        String::from_utf16(trimmed).map_err(|_| WinProcError::Win32Error {
            call: "ConvertSecurityDescriptorToStringSecurityDescriptorW(utf16)",
            code: 0,
        })
    }

    #[allow(unsafe_code)]
    fn apply_owner_only_dacl_with_is_dir(handle: HANDLE, is_dir: bool) -> Result<(), WinProcError> {
        let current_sid = current_user_sid_string()?;
        let sddl = build_owner_only_dacl_sddl(current_sid, is_dir)?;
        let mut wide_sddl: Vec<u16> = sddl.encode_utf16().collect();
        wide_sddl.push(0);

        let mut sd_raw: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `wide_sddl` is a NUL-terminated UTF-16 SDDL string; Windows allocates a
        // `LocalAlloc` security descriptor stored in `sd_raw`.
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
        // SAFETY: `sd_guard.as_ptr()` is a valid security descriptor; `dacl_ptr` borrows
        // interior memory owned by `sd_guard`.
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
        // Fail closed: NEVER permit a missing or NULL DACL (which grants Everyone full access).
        if dacl_present == 0 || dacl_ptr.is_null() {
            return Err(WinProcError::NullDacl);
        }

        // SAFETY: `handle` is a live handle opened with `WRITE_DAC`, and `dacl_ptr`
        // points to a valid non-null ACL owned by `sd_guard`, which stays alive across the call.
        let rc = unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl_ptr,
                ptr::null(),
            )
        };
        drop(sd_guard);
        if rc != ERROR_SUCCESS {
            return Err(map_win32_error("SetSecurityInfo", rc, None));
        }
        Ok(())
    }

    /// Applies a protected private DACL directly on an open non-reparse handle to `path`,
    /// granting Full Control strictly to the current user SID, `NT AUTHORITY\SYSTEM`
    /// (`S-1-5-18`), and `BUILTIN\Administrators` (`S-1-5-32-544`), with `(OI)(CI)` on
    /// directories and no inheritance flags on files.
    pub fn apply_owner_only_dacl(path: &Path) -> Result<(), WinProcError> {
        let (handle, is_dir) =
            open_handle_no_follow(path, READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES, true)?;
        apply_owner_only_dacl_with_is_dir(handle.as_raw(), is_dir)
    }

    /// Applies a protected private DACL directly onto an already-open [`std::fs::File`] handle
    /// (opened with [`PRIVATE_NEW_FILE_ACCESS_MODE`]), verifying via `GetFileInformationByHandle`
    /// that it is not a reparse point with zero path re-open, zero TOCTOU, and zero `MAX_PATH`
    /// sensitivity (`#6088`).
    pub fn apply_owner_only_dacl_on_file(file: &std::fs::File) -> Result<(), WinProcError> {
        let raw = file.as_raw_handle() as HANDLE;
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return Err(WinProcError::Win32Error {
                call: "apply_owner_only_dacl_on_file(invalid_handle)",
                code: 0,
            });
        }
        let is_dir = inspect_handle_no_reparse(raw, true, None)?;
        apply_owner_only_dacl_with_is_dir(raw, is_dir)
    }

    fn map_dpapi_win32_error(call: &'static str, code: u32) -> WinProcError {
        if code == NTE_BAD_KEY_STATE as u32 {
            WinProcError::DpapiKeyStateUnavailable
        } else {
            WinProcError::Win32Error { call, code }
        }
    }

    /// Protects `plaintext` with current-user Windows DPAPI (`CryptProtectData` using strictly
    /// `CRYPTPROTECT_UI_FORBIDDEN` — NEVER `CRYPTPROTECT_LOCAL_MACHINE`), binding `entropy`
    /// (built via [`super::build_dpapi_entropy`]) and omitting any cleartext description.
    ///
    /// The Win32 `LocalAlloc` output buffer is scrubbed via [`ZeroizingLocalAllocGuard`] before
    /// `LocalFree` on every return path.
    #[allow(unsafe_code)]
    pub fn dpapi_protect(plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, WinProcError> {
        if plaintext.is_empty() || plaintext.len() > MAX_DPAPI_PLAINTEXT_BYTES {
            return Err(WinProcError::InvalidDpapiInput(format!(
                "DPAPI plaintext length {} out of bounds (expected 1..={MAX_DPAPI_PLAINTEXT_BYTES})",
                plaintext.len()
            )));
        }
        if entropy.is_empty() || entropy.len() > MAX_DPAPI_ENTROPY_BYTES {
            return Err(WinProcError::InvalidDpapiInput(format!(
                "DPAPI entropy length {} out of bounds (expected 1..={MAX_DPAPI_ENTROPY_BYTES})",
                entropy.len()
            )));
        }

        let data_in = CRYPT_INTEGER_BLOB {
            cbData: plaintext.len() as u32,
            pbData: plaintext.as_ptr().cast_mut(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: entropy.len() as u32,
            pbData: entropy.as_ptr().cast_mut(),
        };
        let mut data_out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };

        // SAFETY: `data_in` and `entropy_blob` point to valid read-only slices bounded by
        // `<= 64 KiB` / `<= 1 KiB`; `szDataDescr`, `pvReserved`, and `pPromptStruct` are null;
        // `dwFlags` is strictly `CRYPTPROTECT_UI_FORBIDDEN` (current-user scope, never
        // `CRYPTPROTECT_LOCAL_MACHINE`). On non-zero return, Windows populates `data_out` with a
        // `LocalAlloc` buffer freed via `ZeroizingLocalAllocGuard`.
        let ok = unsafe {
            CryptProtectData(
                &data_in,
                ptr::null(),
                &entropy_blob,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };
        if ok == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state immediately after failure.
            let code = unsafe { GetLastError() };
            return Err(map_dpapi_win32_error("CryptProtectData", code));
        }

        let out_len = data_out.cbData as usize;
        let out_ptr = data_out.pbData;
        if out_len > 0 && out_ptr.is_null() {
            return Err(WinProcError::Win32Error {
                call: "CryptProtectData(null_output)",
                code: 0,
            });
        }
        // Construct RAII scrub+free guard immediately BEFORE any bounds checks.
        let guard = ZeroizingLocalAllocGuard::new(out_ptr, out_len);
        if out_len == 0 {
            return Err(WinProcError::Win32Error {
                call: "CryptProtectData(empty_output)",
                code: 0,
            });
        }
        if out_len > MAX_DPAPI_CIPHERTEXT_BYTES {
            return Err(WinProcError::DpapiOutputTooLarge {
                bytes: out_len,
                max_bytes: MAX_DPAPI_CIPHERTEXT_BYTES,
            });
        }

        // SAFETY: `out_ptr` is non-null (`out_len > 0`) and backed by live `guard` holding
        // `out_len` initialized bytes written by `CryptProtectData`.
        let out = unsafe { std::slice::from_raw_parts(out_ptr, out_len).to_vec() };
        drop(guard);
        Ok(out)
    }

    /// Decrypts a current-user Windows DPAPI blob (`CryptUnprotectData` using strictly
    /// `CRYPTPROTECT_UI_FORBIDDEN`) with matching `entropy`, returning plaintext wrapped in
    /// [`Zeroizing`].
    ///
    /// The Win32 `LocalAlloc` plaintext buffer is scrubbed via [`ZeroizingLocalAllocGuard`]
    /// BEFORE `LocalFree` on every return path (including oversized output rejections).
    #[allow(unsafe_code)]
    pub fn dpapi_unprotect(
        ciphertext: &[u8],
        entropy: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, WinProcError> {
        if ciphertext.is_empty() || ciphertext.len() > MAX_DPAPI_CIPHERTEXT_BYTES {
            return Err(WinProcError::InvalidDpapiInput(format!(
                "DPAPI ciphertext length {} out of bounds (expected 1..={MAX_DPAPI_CIPHERTEXT_BYTES})",
                ciphertext.len()
            )));
        }
        if entropy.is_empty() || entropy.len() > MAX_DPAPI_ENTROPY_BYTES {
            return Err(WinProcError::InvalidDpapiInput(format!(
                "DPAPI entropy length {} out of bounds (expected 1..={MAX_DPAPI_ENTROPY_BYTES})",
                entropy.len()
            )));
        }

        let data_in = CRYPT_INTEGER_BLOB {
            cbData: ciphertext.len() as u32,
            pbData: ciphertext.as_ptr().cast_mut(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: entropy.len() as u32,
            pbData: entropy.as_ptr().cast_mut(),
        };
        let mut data_out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };

        // SAFETY: `data_in` and `entropy_blob` point to valid read-only slices; `ppszDataDescr`,
        // `pvReserved`, and `pPromptStruct` are null; `dwFlags` is strictly
        // `CRYPTPROTECT_UI_FORBIDDEN`. On non-zero return, Windows populates `data_out` with a
        // `LocalAlloc` plaintext buffer scrubbed and freed via `ZeroizingLocalAllocGuard`.
        let ok = unsafe {
            CryptUnprotectData(
                &data_in,
                ptr::null_mut(),
                &entropy_blob,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };
        if ok == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state immediately after failure.
            let code = unsafe { GetLastError() };
            return Err(map_dpapi_win32_error("CryptUnprotectData", code));
        }

        let out_len = data_out.cbData as usize;
        let out_ptr = data_out.pbData;
        if out_len > 0 && out_ptr.is_null() {
            return Err(WinProcError::Win32Error {
                call: "CryptUnprotectData(null_output)",
                code: 0,
            });
        }
        // Construct RAII scrub+free guard immediately BEFORE any bounds checks so even oversized
        // plaintext allocations are zeroized before `LocalFree`.
        let guard = ZeroizingLocalAllocGuard::new(out_ptr, out_len);
        if out_len > MAX_DPAPI_PLAINTEXT_BYTES {
            return Err(WinProcError::DpapiOutputTooLarge {
                bytes: out_len,
                max_bytes: MAX_DPAPI_PLAINTEXT_BYTES,
            });
        }

        let plaintext = if out_len == 0 {
            Zeroizing::new(Vec::new())
        } else {
            // SAFETY: `out_ptr` is non-null (`out_len > 0`) and backed by live `guard` holding
            // `out_len` initialized plaintext bytes written by `CryptUnprotectData`.
            Zeroizing::new(unsafe { std::slice::from_raw_parts(out_ptr, out_len).to_vec() })
        };
        drop(guard);
        Ok(plaintext)
    }

    /// Resolves the canonical DOS extended UTF-16 path (`\\?\X:\...` or `\\?\UNC\...`, without
    /// trailing NUL) of an open file or directory handle via `GetFinalPathNameByHandleW`.
    #[allow(unsafe_code)]
    fn final_dos_path_units_for_handle(handle: HANDLE) -> Result<Vec<u16>, WinProcError> {
        const MAX_PATH_RETRIES: usize = 4;
        // SAFETY: Sizing query with null buffer and length `0` returns required UTF-16 units
        // INCLUDING the terminating NUL character, or `0` on failure.
        let mut needed =
            unsafe { GetFinalPathNameByHandleW(handle, ptr::null_mut(), 0, VOLUME_NAME_DOS) };
        if needed == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(map_win32_error("GetFinalPathNameByHandleW", code, None));
        }

        for _ in 0..MAX_PATH_RETRIES {
            let needed_usize = needed as usize;
            if needed_usize == 0 || needed_usize > MAX_WIN32_EXTENDED_PATH_UNITS {
                return Err(WinProcError::InvalidPath(format!(
                    "GetFinalPathNameByHandleW path length {needed_usize} exceeds limit {MAX_WIN32_EXTENDED_PATH_UNITS}"
                )));
            }
            let mut buf = vec![0u16; needed_usize];
            // SAFETY: `buf.as_mut_ptr()` points to `buf.len()` writable `u16` elements.
            let written = unsafe {
                GetFinalPathNameByHandleW(
                    handle,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    VOLUME_NAME_DOS,
                )
            };
            if written == 0 {
                // SAFETY: `GetLastError` reads thread-local Win32 error state.
                let code = unsafe { GetLastError() };
                return Err(map_win32_error("GetFinalPathNameByHandleW", code, None));
            }
            let written_usize = written as usize;
            if written_usize >= buf.len() {
                // Path grew concurrently (e.g. parent directory rename); retry with reported size.
                needed = written;
                continue;
            }
            buf.truncate(written_usize);
            if buf.is_empty() || buf.contains(&0) {
                return Err(WinProcError::InvalidPath(
                    "GetFinalPathNameByHandleW returned empty or NUL-containing path".to_owned(),
                ));
            }
            return Ok(buf);
        }

        Err(WinProcError::InvalidPath(
            "GetFinalPathNameByHandleW path unstable across retries".to_owned(),
        ))
    }

    /// 7-step TOCTOU-proof Mark-of-the-Web (`:Zone.Identifier`, `ZoneId=3`) stamper operating on
    /// an already-open regular file handle (accepts `&std::fs::File`, `BorrowedHandle<'_>`, or
    /// `&cap_std::fs::File` via [`AsHandle`]).
    ///
    /// Steps:
    /// 1. `GetFileInformationByHandle` on base handle -> reject reparse points & directories;
    ///    capture NTFS MFT identity `(dwVolumeSerialNumber, nFileIndexHigh, nFileIndexLow)`.
    /// 2. `GetFinalPathNameByHandleW(VOLUME_NAME_DOS)` -> resolve canonical UTF-16 base path.
    /// 3. `prepare_win32_extended_path_units` -> prove base path has zero embedded `:`, traversal,
    ///    device prefixes, or disallowed Win32 chars.
    /// 4. Append compile-time literal `":Zone.Identifier\0"` to validated base path.
    /// 5. `CreateFileW` with `GENERIC_WRITE | FILE_READ_ATTRIBUTES`, shared read/write/delete,
    ///    `CREATE_ALWAYS`, and `FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT`.
    /// 6. `GetFileInformationByHandle` on the ADS handle -> assert non-reparse AND identical
    ///    `(dwVolumeSerialNumber, nFileIndexHigh, nFileIndexLow)` (100% TOCTOU-proof!).
    /// 7. Write exact bytes `b"[ZoneTransfer]\r\nZoneId=3\r\n"`, call `FlushFileBuffers`, and
    ///    close the ADS handle via RAII.
    #[allow(unsafe_code)]
    pub fn stamp_motw_zone_identifier_handle(handle: impl AsHandle) -> Result<(), WinProcError> {
        const ZONE_IDENTIFIER_SUFFIX: &str = ":Zone.Identifier";

        let base_raw = handle.as_handle().as_raw_handle() as HANDLE;
        if base_raw.is_null() || base_raw == INVALID_HANDLE_VALUE {
            return Err(WinProcError::Win32Error {
                call: "stamp_motw_zone_identifier_handle(invalid_handle)",
                code: 0,
            });
        }

        // Step 1: Inspect base handle and capture unique NTFS MFT file identity.
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain POD struct.
        let mut base_info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
        // SAFETY: `base_raw` is a valid borrowed handle and `&mut base_info` is writable.
        if unsafe { GetFileInformationByHandle(base_raw, &mut base_info) } == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(map_win32_error(
                "GetFileInformationByHandle(base)",
                code,
                None,
            ));
        }
        if (base_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(WinProcError::ReparsePoint("<open file handle>".to_owned()));
        }
        if (base_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(WinProcError::InvalidPath(
                "cannot stamp MOTW Zone.Identifier on a directory handle".to_owned(),
            ));
        }
        let base_id = (
            base_info.dwVolumeSerialNumber,
            base_info.nFileIndexHigh,
            base_info.nFileIndexLow,
        );

        // Step 2 & 3: Resolve canonical DOS path from the handle and validate strictly.
        let raw_units = final_dos_path_units_for_handle(base_raw)?;
        let mut ads_wide = prepare_win32_extended_path_units(&raw_units)?;

        // Step 4: Append compile-time static `:Zone.Identifier\0` suffix.
        let suffix_units: Vec<u16> = ZONE_IDENTIFIER_SUFFIX.encode_utf16().collect();
        if ads_wide.len().saturating_add(suffix_units.len() + 1) > MAX_WIN32_EXTENDED_PATH_UNITS {
            return Err(WinProcError::InvalidPath(
                "Zone.Identifier ADS path exceeds maximum extended path length".to_owned(),
            ));
        }
        ads_wide.extend_from_slice(&suffix_units);
        ads_wide.push(0);

        // Step 5: Open `:Zone.Identifier` ADS without following reparse points, coexisting with
        // the already-open base handle.
        let share_mode = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let flags = FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT;
        // SAFETY: `ads_wide` is NUL-terminated UTF-16 valid for the duration of `CreateFileW`.
        let ads_raw = unsafe {
            CreateFileW(
                ads_wide.as_ptr(),
                GENERIC_WRITE | FILE_READ_ATTRIBUTES,
                share_mode,
                ptr::null(),
                CREATE_ALWAYS,
                flags,
                ptr::null_mut(),
            )
        };
        let ads_handle = match OwnedHandle::new(ads_raw) {
            Some(h) => h,
            None => {
                // SAFETY: `GetLastError` reads thread-local Win32 error state.
                let code = unsafe { GetLastError() };
                return Err(map_win32_error("CreateFileW(Zone.Identifier)", code, None));
            }
        };

        // Step 6: Prove TOCTOU identity match on the opened ADS handle before writing a byte.
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain POD struct.
        let mut ads_info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
        // SAFETY: `ads_handle.as_raw()` is a live handle opened with `FILE_READ_ATTRIBUTES`.
        if unsafe { GetFileInformationByHandle(ads_handle.as_raw(), &mut ads_info) } == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(map_win32_error(
                "GetFileInformationByHandle(Zone.Identifier)",
                code,
                None,
            ));
        }
        if (ads_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(WinProcError::ReparsePoint(
                "<Zone.Identifier ADS handle>".to_owned(),
            ));
        }
        let ads_id = (
            ads_info.dwVolumeSerialNumber,
            ads_info.nFileIndexHigh,
            ads_info.nFileIndexLow,
        );
        if ads_id != base_id {
            return Err(WinProcError::FileIdentityMismatch {
                detail: format!(
                    "base file identity (vol={:#x}, idx={:#x}:{:#x}) != ADS identity (vol={:#x}, idx={:#x}:{:#x})",
                    base_id.0, base_id.1, base_id.2, ads_id.0, ads_id.1, ads_id.2
                ),
            });
        }

        // Step 7: Write exact MOTW bytes, flush, and close via RAII.
        let mut remaining = MOTW_ZONE_IDENTIFIER_PAYLOAD;
        while !remaining.is_empty() {
            let mut written: u32 = 0;
            // SAFETY: `ads_handle.as_raw()` is a live synchronous writable handle and `remaining`
            // is a valid read-only byte slice of length `<= 26`.
            let ok = unsafe {
                WriteFile(
                    ads_handle.as_raw(),
                    remaining.as_ptr(),
                    remaining.len() as u32,
                    &mut written,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                // SAFETY: `GetLastError` reads thread-local Win32 error state.
                let code = unsafe { GetLastError() };
                return Err(map_win32_error("WriteFile(Zone.Identifier)", code, None));
            }
            let n = written as usize;
            if n == 0 || n > remaining.len() {
                return Err(WinProcError::Win32Error {
                    call: "WriteFile(Zone.Identifier,invalid_count)",
                    code: 0,
                });
            }
            remaining = &remaining[n..];
        }

        // SAFETY: `ads_handle.as_raw()` is a valid writable handle.
        if unsafe { FlushFileBuffers(ads_handle.as_raw()) } == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(map_win32_error(
                "FlushFileBuffers(Zone.Identifier)",
                code,
                None,
            ));
        }
        drop(ads_handle);
        Ok(())
    }

    /// Convenience wrapper around [`stamp_motw_zone_identifier_handle`] for [`std::fs::File`].
    pub fn stamp_motw_zone_identifier(file: &std::fs::File) -> Result<(), WinProcError> {
        stamp_motw_zone_identifier_handle(file)
    }

    /// Queries free disk bytes available to the calling user on the volume backing an open
    /// non-reparse directory handle (accepts `&std::fs::File`, `BorrowedHandle<'_>`, or
    /// `&cap_std::fs::Dir` via [`AsHandle`]).
    #[allow(unsafe_code)]
    pub fn available_disk_bytes_on_handle(dir_handle: impl AsHandle) -> Result<u64, WinProcError> {
        let raw = dir_handle.as_handle().as_raw_handle() as HANDLE;
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return Err(WinProcError::Win32Error {
                call: "available_disk_bytes_on_handle(invalid_handle)",
                code: 0,
            });
        }

        // Verify the open handle is a real non-reparse directory.
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain POD struct.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
        // SAFETY: `raw` is a valid borrowed handle and `&mut info` is writable.
        if unsafe { GetFileInformationByHandle(raw, &mut info) } == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(map_win32_error(
                "GetFileInformationByHandle(disk_space)",
                code,
                None,
            ));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(WinProcError::ReparsePoint(
                "<open directory handle>".to_owned(),
            ));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            return Err(WinProcError::InvalidPath(
                "available_disk_bytes_on_handle requires a directory handle".to_owned(),
            ));
        }

        let raw_units = final_dos_path_units_for_handle(raw)?;
        let mut wide = prepare_win32_extended_path_units(&raw_units)?;
        wide.push(0);

        let mut free_bytes_available_to_caller: u64 = 0;
        // SAFETY: `wide` is a NUL-terminated canonical UTF-16 directory path and
        // `&mut free_bytes_available_to_caller` is a valid writable `u64`.
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free_bytes_available_to_caller,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(map_win32_error("GetDiskFreeSpaceExW", code, None));
        }
        Ok(free_bytes_available_to_caller)
    }

    #[cfg(test)]
    mod tests {
        use std::io::{Read, Write};
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream, UdpSocket};
        use std::process::{Command, Stdio};

        use super::*;

        #[test]
        fn live_current_user_sid_and_pid_checks() {
            let sid = current_user_sid_string().expect("current user SID must resolve");
            validate_sid_string(sid).expect("SID must pass strict format validation");

            // Fast-path current PID succeeds.
            verify_pid_matches_current_user(std::process::id()).expect("current PID must verify");

            // PID 0 is always rejected fail-closed.
            assert_eq!(
                verify_pid_matches_current_user(0),
                Err(WinProcError::PidMismatch { pid: 0 })
            );
        }

        #[test]
        fn live_tcp_ipv4_and_ipv6_same_process_and_rejection() {
            // IPv4 same-process loopback TCP.
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind v4");
            let local_addr = listener.local_addr().unwrap();
            let client = TcpStream::connect(local_addr).expect("connect v4");
            let (server_stream, peer_addr) = listener.accept().expect("accept v4");

            verify_same_user_tcp_peer(
                peer_addr.ip(),
                peer_addr.port(),
                local_addr.ip(),
                local_addr.port(),
            )
            .expect("live same-process IPv4 TCP peer must verify");

            // Bogus / unused peer port must fail closed.
            assert_eq!(
                verify_same_user_tcp_peer(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    1,
                    local_addr.ip(),
                    local_addr.port(),
                ),
                Err(WinProcError::NotFound)
            );

            // Reversed direction or closed socket fails closed.
            drop(client);
            drop(server_stream);
            assert!(
                verify_same_user_tcp_peer(
                    peer_addr.ip(),
                    peer_addr.port(),
                    local_addr.ip(),
                    local_addr.port(),
                )
                .is_err(),
                "closed TCP peer must fail closed"
            );

            // IPv6 loopback TCP (when IPv6 loopback is enabled on the host).
            if let Ok(listener6) = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) {
                let local6 = listener6.local_addr().unwrap();
                let client6 = TcpStream::connect(local6).expect("connect v6");
                let (server6, peer6) = listener6.accept().expect("accept v6");

                verify_same_user_tcp_peer(peer6.ip(), peer6.port(), local6.ip(), local6.port())
                    .expect("live same-process IPv6 TCP peer must verify");

                drop(client6);
                drop(server6);
                assert!(
                    verify_same_user_tcp_peer(peer6.ip(), peer6.port(), local6.ip(), local6.port())
                        .is_err(),
                    "closed IPv6 TCP peer must fail closed"
                );
            }
        }

        #[test]
        fn cross_process_tcp_client_helper() {
            let Ok(target) = std::env::var("HOGMAN_WIN_PROC_HELPER_TARGET") else {
                return;
            };
            let mut stream = TcpStream::connect(&target).expect("helper connect");
            let _ = stream.write_all(b"hi");
            let _ = stream.flush();
            // Hold TCP socket open until parent closes our stdin pipe.
            let mut hold = Vec::new();
            let _ = std::io::stdin().read_to_end(&mut hold);
        }

        #[test]
        fn live_tcp_cross_process_same_user_sid_verification() {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind v4");
            let local_addr = listener.local_addr().unwrap();
            let exe = std::env::current_exe().expect("current_exe");

            let mut child = Command::new(exe)
                .args([
                    "--exact",
                    "windows_impl::tests::cross_process_tcp_client_helper",
                ])
                .env("HOGMAN_WIN_PROC_HELPER_TARGET", local_addr.to_string())
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn helper child");

            let (mut server_stream, peer_addr) = listener.accept().expect("accept child");
            let mut b = [0u8; 2];
            server_stream.read_exact(&mut b).expect("read greeting");
            assert_eq!(&b, b"hi");

            // Exercises real OpenProcess -> OpenProcessToken -> GetTokenInformation -> EqualSid.
            assert_ne!(child.id(), std::process::id());
            verify_pid_matches_current_user(child.id())
                .expect("same-user child PID must match current user SID");
            verify_same_user_tcp_peer(
                peer_addr.ip(),
                peer_addr.port(),
                local_addr.ip(),
                local_addr.port(),
            )
            .expect("cross-process same-user TCP peer must verify");

            // Close stdin so child exits, then verify the closed connection fails closed.
            drop(child.stdin.take());
            drop(server_stream);
            let status = child.wait().expect("wait child");
            assert!(status.success(), "helper child failed: {status}");

            assert!(
                verify_same_user_tcp_peer(
                    peer_addr.ip(),
                    peer_addr.port(),
                    local_addr.ip(),
                    local_addr.port(),
                )
                .is_err(),
                "exited child TCP peer must fail closed"
            );
        }

        #[test]
        fn live_udp_loopback_wildcard_ipv6_and_closed_rejection() {
            let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind udp server");
            let server_addr = server.local_addr().unwrap();
            let mut buf = [0u8; 16];

            // 1. Concrete 127.0.0.1 loopback sender.
            let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind udp client");
            client.send_to(b"v4", server_addr).expect("send v4");
            let (_, peer) = server.recv_from(&mut buf).expect("recv v4");
            verify_same_user_udp_peer(server_addr.ip(), server_addr.port(), peer.ip(), peer.port())
                .expect("live loopback UDP sender must verify");
            drop(client);
            assert_eq!(
                verify_same_user_udp_peer(
                    server_addr.ip(),
                    server_addr.port(),
                    peer.ip(),
                    peer.port(),
                ),
                Err(WinProcError::NotFound),
                "closed UDP socket must fail closed"
            );

            // 2. Wildcard 0.0.0.0 sender targeting 127.0.0.1.
            let wild = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("bind wildcard udp");
            wild.send_to(b"wild", server_addr).expect("send wild");
            let (_, wild_peer) = server.recv_from(&mut buf).expect("recv wild");
            verify_same_user_udp_peer(
                server_addr.ip(),
                server_addr.port(),
                wild_peer.ip(),
                wild_peer.port(),
            )
            .expect("live wildcard UDP sender must verify");
            drop(wild);
            assert_eq!(
                verify_same_user_udp_peer(
                    server_addr.ip(),
                    server_addr.port(),
                    wild_peer.ip(),
                    wild_peer.port(),
                ),
                Err(WinProcError::NotFound)
            );

            // 3. IPv6 loopback UDP sender (when IPv6 loopback is enabled).
            if let Ok(server6) = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)) {
                let server6_addr = server6.local_addr().unwrap();
                let client6 = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).expect("bind v6 client");
                client6.send_to(b"v6", server6_addr).expect("send v6");
                let (_, peer6) = server6.recv_from(&mut buf).expect("recv v6");
                verify_same_user_udp_peer(
                    server6_addr.ip(),
                    server6_addr.port(),
                    peer6.ip(),
                    peer6.port(),
                )
                .expect("live IPv6 loopback UDP sender must verify");
                drop(client6);
                assert_eq!(
                    verify_same_user_udp_peer(
                        server6_addr.ip(),
                        server6_addr.port(),
                        peer6.ip(),
                        peer6.port(),
                    ),
                    Err(WinProcError::NotFound)
                );
            }
        }

        #[test]
        fn live_current_process_token_isolation() {
            let mut token_raw: HANDLE = ptr::null_mut();
            // SAFETY: `GetCurrentProcess()` returns the current-process pseudo-handle;
            // `OpenProcessToken` writes an owned token handle into `token_raw`.
            #[allow(unsafe_code)]
            let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_raw) };
            assert_ne!(ok, 0, "OpenProcessToken on current process must succeed");
            let token = OwnedHandle::new(token_raw).expect("non-null process token");

            let is_ac =
                query_token_is_app_container(&token).expect("query_token_is_app_container");
            assert_eq!(
                is_ac, 0,
                "current test process must not be running inside an AppContainer"
            );
            let rid = query_token_integrity_rid(&token).expect("query_token_integrity_rid");
            assert!(
                rid >= MIN_PEER_INTEGRITY_RID,
                "current test process integrity RID 0x{rid:x} must be >= Medium (0x{MIN_PEER_INTEGRITY_RID:x})"
            );
            verify_token_isolation(&token, std::process::id())
                .expect("current process token must pass isolation check");
        }

        #[test]
        fn live_dpapi_roundtrip_large_kem_wrong_entropy_env_and_tamper() {
            use crate::build_dpapi_entropy;

            let prod_ent = build_dpapi_entropy("prod", "transport-master-seed").unwrap();
            let dev_ent = build_dpapi_entropy("dev", "transport-master-seed").unwrap();
            let other_slot_ent = build_dpapi_entropy("prod", "pen-gmk-00112233").unwrap();

            // 1. 32-byte key round-trip + distinct fresh ciphertext across repeated seals.
            let secret32 = [0x42u8; 32];
            let ct1 = dpapi_protect(&secret32, &prod_ent).expect("dpapi_protect 32B");
            let ct2 = dpapi_protect(&secret32, &prod_ent).expect("dpapi_protect 32B #2");
            assert_ne!(
                ct1, ct2,
                "repeated DPAPI calls must produce fresh randomized ciphertexts"
            );
            assert!(
                !ct1.windows(secret32.len()).any(|w| w == secret32),
                "DPAPI ciphertext must not contain raw plaintext"
            );
            let pt1 = dpapi_unprotect(&ct1, &prod_ent).expect("dpapi_unprotect 32B");
            assert_eq!(pt1.as_slice(), &secret32);

            // 2. Large 4,600-byte payload (> 3,650-byte HybridKemKeyPair) round-trip.
            let large_secret: Vec<u8> = (0..4600usize).map(|i| (i.wrapping_mul(31) & 0xFF) as u8).collect();
            let large_ct = dpapi_protect(&large_secret, &prod_ent).expect("dpapi_protect 4600B");
            assert!(
                large_ct.len() <= MAX_DPAPI_CIPHERTEXT_BYTES,
                "4600B DPAPI blob must fit well inside MAX_DPAPI_CIPHERTEXT_BYTES"
            );
            let large_pt = dpapi_unprotect(&large_ct, &prod_ent).expect("dpapi_unprotect 4600B");
            assert_eq!(large_pt.as_slice(), large_secret.as_slice());

            // 3. Cross-slot, cross-env, bit-flip tamper, and truncation MUST fail closed.
            assert!(
                dpapi_unprotect(&ct1, &other_slot_ent).is_err(),
                "wrong slot entropy must fail DPAPI unprotect"
            );
            assert!(
                dpapi_unprotect(&ct1, &dev_ent).is_err(),
                "wrong env_tag (dev vs prod) must fail DPAPI unprotect"
            );
            let mut flipped = ct1.clone();
            let mid = flipped.len() / 2;
            flipped[mid] ^= 0x01;
            assert!(
                dpapi_unprotect(&flipped, &prod_ent).is_err(),
                "bit-flipped ciphertext must fail DPAPI unprotect"
            );
            assert!(
                dpapi_unprotect(&ct1[..ct1.len() / 2], &prod_ent).is_err(),
                "truncated ciphertext must fail DPAPI unprotect"
            );

            // 4. Empty / oversized inputs fail closed as InvalidDpapiInput before Win32 call.
            assert!(matches!(
                dpapi_protect(&[], &prod_ent),
                Err(WinProcError::InvalidDpapiInput(_))
            ));
            assert!(matches!(
                dpapi_protect(&secret32, &[]),
                Err(WinProcError::InvalidDpapiInput(_))
            ));
            assert!(matches!(
                dpapi_unprotect(&[], &prod_ent),
                Err(WinProcError::InvalidDpapiInput(_))
            ));
            let oversized = vec![0xAAu8; MAX_DPAPI_PLAINTEXT_BYTES + 1];
            assert!(matches!(
                dpapi_protect(&oversized, &prod_ent),
                Err(WinProcError::InvalidDpapiInput(_))
            ));
        }

        #[test]
        fn live_long_path_over_260_dacl_on_file_and_path() {
            use std::fs::OpenOptions;
            use std::os::windows::fs::OpenOptionsExt;

            let unique = format!(
                "hm-wp-long-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let root = std::env::temp_dir().join(unique);
            let mut deep_dir = root.clone();
            for i in 0..5 {
                deep_dir = deep_dir.join(format!(
                    "segment-{i}-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                ));
            }
            std::fs::create_dir_all(&deep_dir).expect("create >260-char dir tree");
            let long_file = deep_dir.join("sealed-secret-payload-0123456789abcdef.bin");
            let path_len = long_file.as_os_str().encode_wide().count();
            assert!(
                path_len > 260,
                "expected >260-char canonical path, got {path_len}: {}",
                long_file.display()
            );

            // 1. Apply protected DACL directly on the already-open file handle (>260 chars).
            {
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .access_mode(PRIVATE_NEW_FILE_ACCESS_MODE)
                    .open(&long_file)
                    .expect("create >260-char private file");
                apply_owner_only_dacl_on_file(&f)
                    .expect("apply_owner_only_dacl_on_file must succeed on >260-char file");
                f.write_all(b"long-path-dacl-test").expect("write");
                f.sync_all().expect("sync");
            }

            // 2. Read SDDL and re-apply path-based DACL via canonical `\\?\` on >260 chars.
            let file_sddl = read_path_sddl(&long_file, true)
                .expect("read_path_sddl must succeed on >260-char canonical file");
            assert!(
                file_sddl.contains("D:P") && !file_sddl.contains("OICI"),
                "expected protected file DACL without OICI, got: {file_sddl}"
            );
            apply_owner_only_dacl(&long_file)
                .expect("apply_owner_only_dacl must succeed on >260-char canonical file");

            apply_owner_only_dacl(&deep_dir)
                .expect("apply_owner_only_dacl must succeed on >260-char canonical dir");
            let dir_sddl = read_path_sddl(&deep_dir, true)
                .expect("read_path_sddl must succeed on >260-char canonical dir");
            assert!(
                dir_sddl.contains("D:P") && dir_sddl.contains("OICI"),
                "expected protected dir DACL with OICI, got: {dir_sddl}"
            );

            let _ = std::fs::remove_dir_all(&root);
        }

        #[test]
        fn live_motw_zone_identifier_stamps_ntfs_ads_preserves_across_hard_link_and_rejects_dir_and_junction() {
            use std::fs::OpenOptions;
            use std::os::windows::fs::OpenOptionsExt;

            let unique = format!(
                "hm-wp-motw-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let root = std::env::temp_dir().join(unique);
            std::fs::create_dir_all(&root).expect("create temp root");

            // 1. Stamp MOTW on an open regular file handle while base handle remains open.
            let staged_path = root.join("staged-download.bin");
            {
                let mut f = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .open(&staged_path)
                    .expect("create staged file");
                f.write_all(b"untrusted payload").expect("write payload");
                f.sync_all().expect("sync payload");
                stamp_motw_zone_identifier_handle(&f)
                    .expect("stamp_motw_zone_identifier_handle must succeed on NTFS");
            }

            // Read back `:Zone.Identifier` ADS directly and verify exact Internet Zone payload.
            let staged_ads_path = format!("{}:Zone.Identifier", staged_path.display());
            let ads_bytes = std::fs::read(&staged_ads_path).expect("read staged Zone.Identifier");
            assert_eq!(ads_bytes.as_slice(), MOTW_ZONE_IDENTIFIER_PAYLOAD);

            // 2. Hard-link commit + unlink original preserves `:Zone.Identifier` atomically on NTFS.
            let committed_path = root.join("committed-download.bin");
            std::fs::hard_link(&staged_path, &committed_path).expect("hard_link commit");
            std::fs::remove_file(&staged_path).expect("unlink staged name");
            let committed_ads_path = format!("{}:Zone.Identifier", committed_path.display());
            let committed_ads_bytes =
                std::fs::read(&committed_ads_path).expect("read committed Zone.Identifier");
            assert_eq!(committed_ads_bytes.as_slice(), MOTW_ZONE_IDENTIFIER_PAYLOAD);
            assert_eq!(
                std::fs::read(&committed_path).expect("read committed payload"),
                b"untrusted payload"
            );

            // 3. Stamping a directory handle MUST fail closed.
            let dir_handle = OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&root)
                .expect("open dir handle");
            assert!(
                matches!(
                    stamp_motw_zone_identifier_handle(&dir_handle),
                    Err(WinProcError::InvalidPath(_))
                ),
                "MOTW stamper must reject directory handle"
            );
            drop(dir_handle);

            // 4. Stamping an NTFS directory junction reparse point MUST fail closed as ReparsePoint.
            let target_dir = root.join("real-target");
            let junction_dir = root.join("junction-link");
            std::fs::create_dir_all(&target_dir).expect("create target dir");
            let mklink = Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &junction_dir.to_string_lossy(),
                    &target_dir.to_string_lossy(),
                ])
                .output()
                .expect("run mklink /J");
            assert!(
                mklink.status.success(),
                "mklink /J failed: {}",
                String::from_utf8_lossy(&mklink.stderr)
            );
            let junction_handle = OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&junction_dir)
                .expect("open junction handle");
            assert!(
                matches!(
                    stamp_motw_zone_identifier_handle(&junction_handle),
                    Err(WinProcError::ReparsePoint(_))
                ),
                "MOTW stamper must reject reparse point handle"
            );
            drop(junction_handle);

            let _ = std::fs::remove_dir(&junction_dir);
            let _ = std::fs::remove_dir_all(&root);
        }

        #[test]
        fn live_available_disk_bytes_on_handle_returns_nonzero_and_rejects_file_and_junction() {
            use std::fs::OpenOptions;
            use std::os::windows::fs::OpenOptionsExt;

            let unique = format!(
                "hm-wp-disk-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let root = std::env::temp_dir().join(unique);
            std::fs::create_dir_all(&root).expect("create temp root");

            // 1. Open directory handle -> non-zero free disk bytes (also tests BorrowedHandle).
            let dir_handle = OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&root)
                .expect("open dir handle");
            let avail = available_disk_bytes_on_handle(dir_handle.as_handle())
                .expect("available_disk_bytes_on_handle must succeed on directory");
            assert!(avail > 0, "expected >0 available bytes on system volume");
            drop(dir_handle);

            // 2. Regular file handle -> rejected with InvalidPath.
            let file_path = root.join("not-a-dir.txt");
            let file_handle = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&file_path)
                .expect("create regular file");
            assert!(
                matches!(
                    available_disk_bytes_on_handle(&file_handle),
                    Err(WinProcError::InvalidPath(_))
                ),
                "available_disk_bytes_on_handle must reject regular file handle"
            );
            drop(file_handle);

            // 3. NTFS directory junction handle -> rejected fail-closed with ReparsePoint.
            let target_dir = root.join("disk-target");
            let junction_dir = root.join("disk-junction");
            std::fs::create_dir_all(&target_dir).expect("create target dir");
            let mklink = Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &junction_dir.to_string_lossy(),
                    &target_dir.to_string_lossy(),
                ])
                .output()
                .expect("run mklink /J");
            assert!(
                mklink.status.success(),
                "mklink /J failed: {}",
                String::from_utf8_lossy(&mklink.stderr)
            );
            let junction_handle = OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&junction_dir)
                .expect("open junction handle");
            assert!(
                matches!(
                    available_disk_bytes_on_handle(&junction_handle),
                    Err(WinProcError::ReparsePoint(_))
                ),
                "available_disk_bytes_on_handle must reject junction reparse point"
            );
            drop(junction_handle);

            let _ = std::fs::remove_dir(&junction_dir);
            let _ = std::fs::remove_dir_all(&root);
        }
    }
}

#[cfg(windows)]
pub use windows_impl::{
    PRIVATE_NEW_FILE_ACCESS_MODE, apply_owner_only_dacl, apply_owner_only_dacl_on_file,
    available_disk_bytes_on_handle, current_user_sid_string, dpapi_protect, dpapi_unprotect,
    read_path_sddl, stamp_motw_zone_identifier, stamp_motw_zone_identifier_handle,
    verify_pid_matches_current_user, verify_same_user_tcp_peer, verify_same_user_udp_peer,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_and_ip_decoders_mask_upper_bits_and_unmap_ipv4() {
        // Port 443 (0x01BB) in network byte order in the low 16 bits, with dirty upper 16 bits.
        let raw_443_be = u32::from(443u16.to_be()) | 0xDEAD_0000;
        assert_eq!(decode_win32_port(raw_443_be), 443);

        let raw_8080_be = u32::from(8080u16.to_be()) | 0xBEEF_0000;
        assert_eq!(decode_win32_port(raw_8080_be), 8080);

        assert_eq!(decode_win32_port(0xFFFF_0000), 0);

        // IPv4 decoding preserves network byte order stored in native u32.
        let loopback_raw = u32::from_ne_bytes([127, 0, 0, 1]);
        assert_eq!(decode_win32_ipv4(loopback_raw), Ipv4Addr::LOCALHOST);
        let unspec_raw = u32::from_ne_bytes([0, 0, 0, 0]);
        assert_eq!(decode_win32_ipv4(unspec_raw), Ipv4Addr::UNSPECIFIED);

        // IPv6 decoding unmaps ::ffff:127.0.0.1 to IPv4 127.0.0.1 and preserves ::1.
        let mapped = Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets();
        assert_eq!(decode_win32_ipv6(mapped), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(
            decode_win32_ipv6(Ipv6Addr::LOCALHOST.octets()),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
    }

    #[test]
    fn tcp_matching_requires_exact_single_established_row() {
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let base_row = TcpRow {
            state: MIB_TCP_STATE_ESTAB_VALUE,
            local_ip: lo,
            local_port: 54321,
            remote_ip: lo,
            remote_port: 1080,
            owning_pid: 4242,
        };

        // Exact single match succeeds.
        assert_eq!(
            match_tcp_peer_pid(&[base_row], lo, 54321, lo, 1080),
            Ok(4242)
        );

        // Non-ESTABLISHED state ignored -> NotFound.
        let listen_row = TcpRow {
            state: 2,
            ..base_row
        };
        assert_eq!(
            match_tcp_peer_pid(&[listen_row], lo, 54321, lo, 1080),
            Err(WinProcError::NotFound)
        );

        // Duplicate matching rows fail closed as Ambiguous EVEN when PID is identical.
        assert_eq!(
            match_tcp_peer_pid(&[base_row, base_row], lo, 54321, lo, 1080),
            Err(WinProcError::Ambiguous { count: 2 })
        );

        // Duplicate matching rows with different PIDs fail closed as Ambiguous.
        let other_pid_row = TcpRow {
            owning_pid: 9999,
            ..base_row
        };
        assert_eq!(
            match_tcp_peer_pid(&[base_row, other_pid_row], lo, 54321, lo, 1080),
            Err(WinProcError::Ambiguous { count: 2 })
        );
    }

    #[test]
    fn udp_matching_checks_concrete_and_wildcard_rows_and_verifies_every_pid() {
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let unspec_v4 = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let unspec_v6 = IpAddr::V6(Ipv6Addr::UNSPECIFIED);

        let rows = [
            UdpRow {
                local_ip: lo,
                local_port: 55555,
                owning_pid: 100,
            },
            UdpRow {
                local_ip: unspec_v4,
                local_port: 55555,
                owning_pid: 200,
            },
            UdpRow {
                local_ip: unspec_v6,
                local_port: 55555,
                owning_pid: 300,
            },
            UdpRow {
                local_ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
                local_port: 55555,
                owning_pid: 400,
            },
            UdpRow {
                local_ip: lo,
                local_port: 55556,
                owning_pid: 500,
            },
        ];

        // All 3 matching rows (concrete 127.0.0.1 + 0.0.0.0 + ::) must be visited; ::1 and
        // port 55556 must be ignored.
        let mut seen = Vec::new();
        verify_udp_peer_rows(&rows, lo, 55555, |pid| {
            seen.push(pid);
            Ok(())
        })
        .expect("all matching UDP rows accepted");
        assert_eq!(seen, vec![100, 200, 300]);

        // If ANY matching row (e.g. a wildcard socket owned by another user) fails PID check,
        // verification must fail closed even though an earlier row passed.
        let err = verify_udp_peer_rows(&rows, lo, 55555, |pid| {
            if pid == 200 {
                Err(WinProcError::AccessDenied {
                    call: "OpenProcess",
                    pid: Some(pid),
                })
            } else {
                Ok(())
            }
        });
        assert_eq!(
            err,
            Err(WinProcError::AccessDenied {
                call: "OpenProcess",
                pid: Some(200),
            })
        );

        // Zero matching rows -> NotFound.
        assert_eq!(
            verify_udp_peer_rows(&rows, lo, 60000, |_| Ok(())),
            Err(WinProcError::NotFound)
        );
    }

    #[test]
    fn validate_table_len_rejects_truncation_and_overflow() {
        assert_eq!(validate_table_len(4, 24, 0, 4, "test"), Ok(0));
        assert_eq!(validate_table_len(4, 24, 2, 52, "test"), Ok(2));

        // 1 byte short -> TruncatedTable.
        assert_eq!(
            validate_table_len(4, 24, 2, 51, "test"),
            Err(WinProcError::TruncatedTable { call: "test" })
        );
        // Header shorter than table_offset -> TruncatedTable.
        assert_eq!(
            validate_table_len(4, 24, 0, 3, "test"),
            Err(WinProcError::TruncatedTable { call: "test" })
        );
        // Overflow in count * row_size -> TruncatedTable.
        assert_eq!(
            validate_table_len(4, usize::MAX / 2, u32::MAX, usize::MAX, "test"),
            Err(WinProcError::TruncatedTable { call: "test" })
        );
    }

    #[test]
    fn sid_validation_and_owner_only_sddl_builder() {
        let user_sid = "S-1-5-21-1000-2000-3000-1001";
        assert_eq!(
            build_owner_only_dacl_sddl(user_sid, true).unwrap(),
            "D:P(A;OICI;FA;;;S-1-5-21-1000-2000-3000-1001)(A;OICI;FA;;;S-1-5-18)(A;OICI;FA;;;S-1-5-32-544)"
        );
        assert_eq!(
            build_owner_only_dacl_sddl(user_sid, false).unwrap(),
            "D:P(A;;FA;;;S-1-5-21-1000-2000-3000-1001)(A;;FA;;;S-1-5-18)(A;;FA;;;S-1-5-32-544)"
        );

        // Deduplicates when current SID is already SYSTEM or BUILTIN\Administrators.
        assert_eq!(
            build_owner_only_dacl_sddl(SYSTEM_SID, true).unwrap(),
            "D:P(A;OICI;FA;;;S-1-5-18)(A;OICI;FA;;;S-1-5-32-544)"
        );
        assert_eq!(
            build_owner_only_dacl_sddl(BUILTIN_ADMINS_SID, false).unwrap(),
            "D:P(A;;FA;;;S-1-5-32-544)(A;;FA;;;S-1-5-18)"
        );

        // Rejects malformed / injection SIDs.
        for bad in [
            "",
            "SY",
            "S-2-5-18",
            "S-1-",
            "S-1-5-",
            "S-1--5",
            "S-1-5-18)(A;;FA;;;WD",
            "S-1-5-18;extra",
        ] {
            assert!(
                validate_sid_string(bad).is_err(),
                "must reject malformed SID: {bad:?}"
            );
        }
    }

    #[test]
    fn normalize_peer_tuple_rejects_invalid_and_self_tuples() {
        let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let mapped = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());

        assert_eq!(
            normalize_peer_tuple(mapped, 50000, v4, 1080),
            Ok((v4, 50000, v4, 1080))
        );
        assert_eq!(
            normalize_peer_tuple(v4, 0, v4, 1080),
            Err(WinProcError::NotFound)
        );
        assert_eq!(
            normalize_peer_tuple(v4, 50000, v6, 1080),
            Err(WinProcError::NotFound)
        );
        assert_eq!(
            normalize_peer_tuple(v4, 1080, v4, 1080),
            Err(WinProcError::NotFound)
        );
    }

    #[test]
    fn build_dpapi_entropy_validates_env_and_slot_and_separates_domains() {
        let prod_seed = build_dpapi_entropy("prod", "transport-master-seed").unwrap();
        let dev_seed = build_dpapi_entropy("dev", "transport-master-seed").unwrap();
        let prod_gmk = build_dpapi_entropy("prod", "pen-gmk-0123456789abcdef").unwrap();

        // Exact wire layout: b"hogman-dpapi-v1\0" || len(env) || env || len(slot) || slot.
        let mut expected = Vec::new();
        expected.extend_from_slice(b"hogman-dpapi-v1\0");
        expected.extend_from_slice(&4u32.to_be_bytes());
        expected.extend_from_slice(b"prod");
        expected.extend_from_slice(&21u32.to_be_bytes());
        expected.extend_from_slice(b"transport-master-seed");
        assert_eq!(prod_seed, expected);

        assert_ne!(prod_seed, dev_seed);
        assert_ne!(prod_seed, prod_gmk);
        assert!(prod_seed.len() <= MAX_DPAPI_ENTROPY_BYTES);

        // Max valid slot length (128 bytes) and allowed characters [A-Za-z0-9._-].
        let max_slot = "A0._-".repeat(25) + "xyz";
        assert_eq!(max_slot.len(), 128);
        assert!(build_dpapi_entropy("prod", &max_slot).is_ok());

        // Reject unsupported env tags.
        for bad_env in ["", "PROD", "staging", "prod ", "dev\0"] {
            assert!(
                matches!(
                    build_dpapi_entropy(bad_env, "transport-master-seed"),
                    Err(WinProcError::InvalidDpapiInput(_))
                ),
                "must reject env_tag {bad_env:?}"
            );
        }

        // Reject empty, oversized, or non-ASCII / path-separator slot names.
        let too_long = "a".repeat(129);
        for bad_slot in [
            "",
            too_long.as_str(),
            "slot/slash",
            "slot\\backslash",
            "slot:colon",
            "slot space",
            "slot\0nul",
            "slot-é",
        ] {
            assert!(
                matches!(
                    build_dpapi_entropy("prod", bad_slot),
                    Err(WinProcError::InvalidDpapiInput(_))
                ),
                "must reject slot_name {bad_slot:?}"
            );
        }
    }

    #[test]
    fn validate_peer_token_isolation_rejects_appcontainer_and_below_medium_integrity() {
        // Medium (0x2000), MediumPlus (0x2100), High (0x3000), System (0x4000) pass when not AppContainer.
        for rid in [0x2000u32, 0x2100, 0x3000, 0x4000] {
            assert_eq!(validate_peer_token_isolation(4242, 0, rid), Ok(()));
        }

        // AppContainer is rejected even with Medium or High integrity RID.
        for ac in [1u32, 2, u32::MAX] {
            assert_eq!(
                validate_peer_token_isolation(4242, ac, 0x2000),
                Err(WinProcError::AppContainerPeer { pid: 4242 })
            );
            assert_eq!(
                validate_peer_token_isolation(4242, ac, 0x3000),
                Err(WinProcError::AppContainerPeer { pid: 4242 })
            );
        }

        // Untrusted (0x0000), Low (0x1000), and 0x1FFF are rejected when not AppContainer.
        for rid in [0x0000u32, 0x1000, 0x1FFF] {
            assert_eq!(
                validate_peer_token_isolation(4242, 0, rid),
                Err(WinProcError::LowIntegrityPeer { pid: 4242, rid })
            );
        }
    }

    #[test]
    fn prepare_win32_extended_path_prefixes_only_strictly_canonical_and_fails_closed_on_long_noncanonical() {
        // 1. Strictly canonical drive-absolute paths get `\\?\` prefix.
        assert_eq!(
            prepare_win32_extended_path(r"C:\").unwrap(),
            r"\\?\C:\"
        );
        assert_eq!(
            prepare_win32_extended_path(r"C:\ProgramData\hogman\state\keys\seed.key").unwrap(),
            r"\\?\C:\ProgramData\hogman\state\keys\seed.key"
        );
        assert_eq!(
            prepare_win32_extended_path(r"d:\state\.dotfile.tmp-0123abcd").unwrap(),
            r"\\?\d:\state\.dotfile.tmp-0123abcd"
        );

        // 2. >260-char canonical drive path gets `\\?\` prefix cleanly.
        let deep_seg = "a".repeat(55);
        let long_canonical = format!(
            r"C:\ProgramData\hogman\state\{deep_seg}\{deep_seg}\{deep_seg}\{deep_seg}\{deep_seg}\file.key"
        );
        assert!(long_canonical.len() > 260);
        assert_eq!(
            prepare_win32_extended_path(&long_canonical).unwrap(),
            format!(r"\\?\{long_canonical}")
        );

        // 3. Strictly canonical UNC absolute paths get `\\?\UNC\` prefix.
        assert_eq!(
            prepare_win32_extended_path(r"\\fileserver\share").unwrap(),
            r"\\?\UNC\fileserver\share"
        );
        assert_eq!(
            prepare_win32_extended_path(r"\\fileserver\share\dir\file.bin").unwrap(),
            r"\\?\UNC\fileserver\share\dir\file.bin"
        );
        let long_unc = format!(
            r"\\fileserver\share\{deep_seg}\{deep_seg}\{deep_seg}\{deep_seg}\{deep_seg}\file.bin"
        );
        assert!(long_unc.len() > 260);
        assert_eq!(
            prepare_win32_extended_path(&long_unc).unwrap(),
            format!(r"\\?\UNC\{}", &long_unc[2..])
        );

        // 4. Valid already-prefixed `\\?\` extended paths pass through unchanged.
        for already_valid in [
            r"\\?\C:\",
            r"\\?\C:\ProgramData\hogman\file.key",
            r"\\?\UNC\fileserver\share\dir\file.bin",
        ] {
            assert_eq!(
                prepare_win32_extended_path(already_valid).unwrap(),
                already_valid
            );
        }

        // 5. Win32 device namespace paths (`\\.\...` and slash variants) and malformed `\\?\`
        //    paths ALWAYS fail closed (`#6098`).
        for bad_prefixed in [
            r"\\?\",
            r"\\?\C:relative",
            r"\\?\relative\path",
            r"\\?\UNC\",
            r"\\?\UNC\onlyserver",
            r"\\?\C:\foo\..\bar",
            r"\\?\C:\foo\.\bar",
            r"\\?\C:\foo/bar",
            r"\\?\C:\foo\\bar",
            r"\\?\C:\foo.",
            r"\\?\C:\foo ",
            r"\\?\C:\dir\trailing\",
            r"\\.\",
            r"\\.\pipe\hogman-daemon",
            r"\\.\PhysicalDrive0",
            r"\\.\C:\ProgramData\hogman\file.key",
            r"//./pipe/hogman-daemon",
            r"\\.\pipe\..\evil",
            r"\\.\pipe/slash",
        ] {
            assert!(
                matches!(
                    prepare_win32_extended_path(bad_prefixed),
                    Err(WinProcError::InvalidPath(_))
                ),
                "must reject malformed extended or device path: {bad_prefixed:?}"
            );
        }

        // 5b. NTFS Alternate Data Streams (`:`), disallowed Win32 filename characters (`<>"|?*`),
        //     and ASCII control characters (`< 0x20` or `0x7F`) fail closed on ALL path forms
        //     (short, long, `\\?\`, UNC, and relative) (`#6098`).
        for bad_segment_chars in [
            r"C:\a\file.txt:stream",
            r"C:\a\file.txt:$DATA",
            r"\\?\C:\a\file.txt:stream",
            r"\\fileserver\share\file.txt:stream",
            r"relative\file.txt:stream",
            r"C:\a\bad<name",
            r"C:\a\bad>name",
            "C:\\a\\bad\"name",
            r"C:\a\bad|name",
            r"C:\a\bad?name",
            r"C:\a\bad*name",
            r"\\?\C:\a\bad*name",
            r"\\fileserver\share\bad?name",
            "C:\\a\\ctrl\x01name",
            "C:\\a\\ctrl\tname",
            "C:\\a\\ctrl\nname",
            "C:\\a\\ctrl\x1fname",
            "C:\\a\\del\x7fname",
            "\\\\?\\C:\\a\\ctrl\x07name",
            "\\\\?\\C:\\a\\del\x7fname",
            "relative\\ctrl\x01name",
        ] {
            assert!(
                matches!(
                    prepare_win32_extended_path(bad_segment_chars),
                    Err(WinProcError::InvalidPath(_))
                ),
                "must reject ADS / disallowed Win32 char / control char: {bad_segment_chars:?}"
            );
        }

        // 6. Long (>=248-char) non-canonical paths MUST FAIL CLOSED (never normalized, never `\\?\`).
        let long_base = format!(r"C:\{deep_seg}\{deep_seg}\{deep_seg}\{deep_seg}\{deep_seg}");
        for bad_long in [
            format!(r"{long_base}/forward.key"),
            format!(r"{long_base}\.\dot.key"),
            format!(r"{long_base}\..\parent.key"),
            format!(r"{long_base}\\empty.key"),
            format!(r"{long_base}\trailing-dot."),
            format!(r"{long_base}\trailing-space "),
            format!(r"{long_base}\dir.\file.key"),
            format!(r"{long_base}\dir \file.key"),
            format!(r"{long_base}\trailing-slash\"),
            format!(r"relative\{deep_seg}\{deep_seg}\{deep_seg}\{deep_seg}\{deep_seg}\file.key"),
        ] {
            assert!(
                bad_long.len() >= WIN32_EXTENDED_PATH_THRESHOLD,
                "test path must be >= {WIN32_EXTENDED_PATH_THRESHOLD}: len={}",
                bad_long.len()
            );
            assert!(
                matches!(
                    prepare_win32_extended_path(&bad_long),
                    Err(WinProcError::InvalidPath(_))
                ),
                "must fail closed on long non-canonical path: {bad_long:?}"
            );
        }

        // 7. Short (<248-char) non-canonical/relative paths stay unprefixed so Win32 keeps
        //    normalizing them (never bypassing Win32 normalization with `\\?\`).
        for short_noncanonical in [
            r"C:\foo/bar",
            r"C:\foo\.\bar",
            r"C:\foo\..\bar",
            r"C:\foo\\bar",
            r"relative\path\file.key",
        ] {
            let out = prepare_win32_extended_path(short_noncanonical).unwrap();
            assert_eq!(out, short_noncanonical);
            assert!(!out.starts_with(r"\\?\"));
        }

        // 8. Empty path and interior NUL fail closed.
        assert!(matches!(
            prepare_win32_extended_path(""),
            Err(WinProcError::InvalidPath(_))
        ));
        assert!(matches!(
            prepare_win32_extended_path("C:\\foo\0bar"),
            Err(WinProcError::InvalidPath(_))
        ));
    }
}
