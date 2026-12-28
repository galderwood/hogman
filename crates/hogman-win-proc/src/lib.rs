//! Minimal, audited Windows Win32 FFI wrapper for:
//! 1. Fail-closed same-SID loopback TCP and UDP peer verification (`GetExtendedTcpTable`,
//!    `GetExtendedUdpTable`, `OpenProcess`, `OpenProcessToken`, `GetTokenInformation`,
//!    `EqualSid`).
//! 2. Handle-based, reparse-point-safe Windows Security Descriptor (`SDDL`) inspection and
//!    protected owner-only DACL enforcement (`CreateFileW`, `GetFileInformationByHandle`,
//!    `GetSecurityInfo`, `SetSecurityInfo`), eliminating slow per-call `powershell.exe`
//!    subprocesses.
//!
//! Why this crate exists:
//! - Isolating the small, audited Win32 FFI surface here preserves `#![forbid(unsafe_code)]`
//!   across `hogman-cli`, `hogman-hostd`, `hogman-acme`, `hogman-net`, and `hogman-dag`.
//! - On non-Windows targets, this crate compiles with zero `unsafe` code and zero platform
//!   dependencies while keeping pure decoding, bounds-validation, matching, SID-validation,
//!   and SDDL-construction logic unit-tested across every OS.
//!
//! Security note on Windows UDP peer verification:
//! - Unlike `MIB_TCPROW_OWNER_PID` / `MIB_TCP6ROW_OWNER_PID`, Windows's `MIB_UDPROW_OWNER_PID`
//!   and `MIB_UDP6ROW_OWNER_PID` expose only the local bind `(local_ip, local_port, dwOwningPid)`
//!   with no remote endpoint. Per-datagram loopback UDP verification on Windows is therefore
//!   weaker than TCP's exact 4-tuple check: it proves that at least one local UDP socket is
//!   bound to `(peer_ip | wildcard, peer_port)` and that **every** matching socket belongs to
//!   the current process's user SID (failing closed on `ERROR_ACCESS_DENIED`, dead PID,
//!   invalid SID, or any SID mismatch to defeat multi-user `SO_REUSEADDR` / wildcard hijacks).

#![deny(unsafe_code)]

use std::error::Error;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Maximum retries when `GetExtendedTcpTable` / `GetExtendedUdpTable` reports
/// `ERROR_INSUFFICIENT_BUFFER` due to concurrent socket table growth.
pub const MAX_TABLE_RETRIES: usize = 8;

/// Hard upper bound (`16 MiB`) on IP Helper table buffer allocations.
pub const MAX_TABLE_BYTES: usize = 16 * 1024 * 1024;

/// Extra headroom (`4 KiB`) added when sizing IP Helper table buffers to absorb churn.
pub const HEADROOM_BYTES: usize = 4096;

/// Hard upper bound (`64 KiB`) on `GetTokenInformation(TokenUser)` buffers.
pub const MAX_TOKEN_USER_BYTES: usize = 64 * 1024;

/// Numeric value of `MIB_TCP_STATE_ESTAB` (`5`) shared by pure-Rust matching logic and tests.
const MIB_TCP_STATE_ESTAB_VALUE: u32 = 5;

/// Well-known numeric SID for `NT AUTHORITY\SYSTEM` (`SY`).
const SYSTEM_SID: &str = "S-1-5-18";

/// Well-known numeric SID for `BUILTIN\Administrators` (`BA`).
const BUILTIN_ADMINS_SID: &str = "S-1-5-32-544";

/// Fail-closed error returned by Windows peer-SID verification and Win32 ACL helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinProcError {
    /// No matching socket row was present in the Windows IP Helper table.
    NotFound,
    /// Multiple TCP rows matched the exact 4-tuple (rejected fail-closed even for the same PID).
    Ambiguous { count: usize },
    /// Owning process PID was `0` or its token user SID did not match the current process SID.
    PidMismatch { pid: u32 },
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

/// Builds a protected owner-only DACL SDDL string granting `FA` (Full Control) strictly to
/// `current_sid`, `SYSTEM` (`S-1-5-18`), and `BUILTIN\Administrators` (`S-1-5-32-544`),
/// deduplicating when `current_sid` is already `S-1-5-18` or `S-1-5-32-544`.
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
mod windows_impl {
    use std::ffi::c_void;
    use std::mem::{align_of, offset_of, size_of, zeroed};
    use std::net::IpAddr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;
    use std::sync::OnceLock;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_DATA,
        ERROR_NOT_SUPPORTED, ERROR_SUCCESS, FALSE, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
        LocalFree, NO_ERROR,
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
    use windows_sys::Win32::Security::{
        ACL, CopySid, DACL_SECURITY_INFORMATION, EqualSid, GROUP_SECURITY_INFORMATION,
        GetLengthSid, GetSecurityDescriptorDacl, GetTokenInformation, IsValidSid,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, OpenProcess, OpenProcessToken,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    use super::{
        HEADROOM_BYTES, MAX_TABLE_BYTES, MAX_TABLE_RETRIES, MAX_TOKEN_USER_BYTES,
        MIB_TCP_STATE_ESTAB_VALUE, TcpRow, UdpRow, WinProcError, build_owner_only_dacl_sddl,
        decode_win32_ipv4, decode_win32_ipv6, decode_win32_port, match_tcp_peer_pid,
        normalize_peer_tuple, validate_sid_string, validate_table_len, verify_udp_peer_rows,
    };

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

    /// RAII wrapper around an owned Win32 `HANDLE` that closes it on drop.
    struct OwnedHandle(HANDLE);

    impl OwnedHandle {
        fn new(raw: HANDLE) -> Option<Self> {
            if raw.is_null() || raw == INVALID_HANDLE_VALUE {
                None
            } else {
                Some(Self(raw))
            }
        }

        fn as_raw(&self) -> HANDLE {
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
    struct LocalAllocGuard(*mut c_void);

    impl LocalAllocGuard {
        fn new(ptr: *mut c_void) -> Option<Self> {
            if ptr.is_null() { None } else { Some(Self(ptr)) }
        }

        fn as_ptr(&self) -> *mut c_void {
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

    fn map_win32_error(call: &'static str, code: u32, pid: Option<u32>) -> WinProcError {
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

    /// Verifies that `pid` belongs to the exact same Windows user SID as the current process,
    /// failing closed on `pid == 0`, `ERROR_ACCESS_DENIED`, dead PIDs, invalid SIDs, or SID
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
        let mut wide: Vec<u16> = Vec::with_capacity(os.len() + 1);
        for unit in os.encode_wide() {
            if unit == 0 {
                return Err(WinProcError::InvalidPath(
                    "path contains interior NUL".to_owned(),
                ));
            }
            wide.push(unit);
        }
        wide.push(0);
        Ok(wide)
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

        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a POD struct of integers and `FILETIME`s.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
        // SAFETY: `handle.as_raw()` is a live handle opened with `FILE_READ_ATTRIBUTES`, and
        // `&mut info` points to a valid writable `BY_HANDLE_FILE_INFORMATION`.
        let ok = unsafe { GetFileInformationByHandle(handle.as_raw(), &mut info) };
        if ok == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(map_win32_error("GetFileInformationByHandle", code, None));
        }

        if reject_reparse_point && (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(WinProcError::ReparsePoint(path.display().to_string()));
        }
        let is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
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

    /// Applies a protected owner-only DACL directly on an open non-reparse handle to `path`,
    /// granting Full Control strictly to the current user SID, `SYSTEM` (`S-1-5-18`), and
    /// `BUILTIN\Administrators` (`S-1-5-32-544`), with `(OI)(CI)` on directories and no
    /// inheritance flags on files.
    #[allow(unsafe_code)]
    pub fn apply_owner_only_dacl(path: &Path) -> Result<(), WinProcError> {
        let (handle, is_dir) =
            open_handle_no_follow(path, READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES, true)?;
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

        // SAFETY: `handle.as_raw()` is a live handle opened with `WRITE_DAC`, and `dacl_ptr`
        // points to a valid non-null ACL owned by `sd_guard`, which stays alive across the call.
        let rc = unsafe {
            SetSecurityInfo(
                handle.as_raw(),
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
    }
}

#[cfg(windows)]
pub use windows_impl::{
    apply_owner_only_dacl, current_user_sid_string, read_path_sddl,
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
}
