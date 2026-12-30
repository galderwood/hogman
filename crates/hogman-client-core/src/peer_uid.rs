//! Pure-safe-Rust (`#![forbid(unsafe_code)]`) loopback TCP and UDP local peer UID
//! verification for `hogman-cli` local listeners (`#4322 #6`, `I-150`).
//!
//! Security contract (V1 parity):
//! - Prevents other local OS users on a multi-user host from connecting to the
//!   blind `CONNECT` proxy or Direct-Only game TCP/UDP tunnels
//!   bound on `127.0.0.1` / `::1`.
//! - Linux: parses `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`, and
//!   `/proc/net/udp6` directly; reads current effective UID from `/proc/self/status`
//!   (falling back to `/proc/self` metadata UID).
//! - macOS: verifies peer socket ownership directly via the audited `hogman-darwin-proc`
//!   `libproc` crate (`proc_listpids` + `proc_pidinfo(PROC_PIDTBSDINFO/PROC_PIDLISTFDS)` +
//!   `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)`) with strict PID/FD/wall-clock bounds and
//!   reads current effective UID via `hogman_darwin_proc::effective_uid()`. On macOS 27+,
//!   `net.inet.{tcp,udp}.pcblist64` filters non-Apple callers to zero peer records, while
//!   same-UID `libproc` inspection remains authoritative.
//! - Windows: verifies peer socket ownership directly via the audited `hogman-win-proc`
//!   crate (`GetExtendedTcpTable` / `GetExtendedUdpTable` + `OpenProcess` +
//!   `OpenProcessToken` + `GetTokenInformation` for `TokenUser`, `TokenIsAppContainer`, and
//!   `TokenIntegrityLevel` + `EqualSid`), rejecting AppContainer sandboxes
//!   (`TokenIsAppContainer != 0`) and below-Medium integrity peers (`RID < 0x2000`). Note that
//!   `MIB_UDPROW_OWNER_PID` and `MIB_UDP6ROW_OWNER_PID` have no remote endpoint, so
//!   per-datagram Windows UDP verification is weaker than TCP's exact 4-tuple check: it
//!   proves all local sockets bound to `(peer_ip | wildcard, peer_port)` belong to the
//!   current user SID at Medium+ integrity outside an AppContainer (failing closed on
//!   `ERROR_ACCESS_DENIED`, dead PID, AppContainer/Low-IL token, or SID mismatch). Note also
//!   that on Windows, protected local state DACLs grant Full Control strictly to
//!   `{current user SID, NT AUTHORITY\SYSTEM (S-1-5-18), BUILTIN\Administrators (S-1-5-32-544)}`
//!   (equivalent to Unix root/admin trust on the local host).
//! - Fails closed if the peer socket is missing, non-loopback, ambiguous across
//!   UIDs/SIDs (e.g. multi-user `SO_REUSEPORT`/`SO_REUSEADDR`), or owned by a different user.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::OnceLock;

pub use hogman_net::target_validation::unmap_ip;

/// Returns the current process's effective Unix UID using zero `unsafe` code,
/// cached in a process-wide [`OnceLock`].
pub fn current_uid() -> Result<u32, String> {
    static CACHED_UID: OnceLock<u32> = OnceLock::new();
    if let Some(&uid) = CACHED_UID.get() {
        return Ok(uid);
    }

    #[cfg(target_os = "linux")]
    let uid = {
        use std::os::unix::fs::MetadataExt;
        if let Ok(status) = std::fs::read_to_string("/proc/self/status")
            && let Some(euid) = status.lines().find_map(|line| {
                let rest = line.strip_prefix("Uid:")?;
                let mut cols = rest.split_whitespace();
                let _real = cols.next()?;
                let eff = cols.next()?;
                eff.parse::<u32>().ok()
            })
        {
            euid
        } else {
            std::fs::metadata("/proc/self")
                .map_err(|err| format!("failed reading /proc/self UID: {err}"))?
                .uid()
        }
    };

    #[cfg(target_os = "macos")]
    let uid = hogman_darwin_proc::effective_uid();

    #[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
    let uid = {
        let out = std::process::Command::new("/usr/bin/id")
            .arg("-u")
            .output()
            .map_err(|err| format!("failed executing /usr/bin/id -u: {err}"))?;
        if !out.status.success() {
            return Err(format!("/usr/bin/id -u exited with status {}", out.status));
        }
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u32>()
            .map_err(|err| format!("invalid UID returned by /usr/bin/id -u: {err}"))?
    };

    #[cfg(not(unix))]
    {
        Err("loopback peer UID verification is unsupported on this OS".to_owned())
    }

    #[cfg(unix)]
    {
        let _ = CACHED_UID.set(uid);
        Ok(uid)
    }
}

/// Validates that `peer` and `local` are concrete loopback TCP endpoints of the same IP
/// family with non-zero ports and returns `(peer_ip, peer_port, server_ip, server_port)`.
pub fn parse_loopback_tcp_tuple(
    peer: SocketAddr,
    local: SocketAddr,
) -> Result<(IpAddr, u16, IpAddr, u16), String> {
    if peer.port() == 0 || local.port() == 0 {
        return Err("invalid TCP port 0".to_owned());
    }
    let peer_ip = unmap_ip(peer.ip());
    let server_ip = unmap_ip(local.ip());
    if !peer_ip.is_loopback() || !server_ip.is_loopback() {
        return Err("non-loopback TCP peer rejected".to_owned());
    }
    if peer_ip.is_ipv4() != server_ip.is_ipv4() {
        return Err("mismatched TCP IP family".to_owned());
    }
    Ok((peer_ip, peer.port(), server_ip, local.port()))
}

/// Validates that `local` (listener) and `peer` (sender) are valid loopback UDP endpoints
/// of the same IP family with non-zero ports and distinct addresses.
pub fn parse_loopback_udp_tuple(
    local: SocketAddr,
    peer: SocketAddr,
) -> Result<(IpAddr, u16, IpAddr, u16), String> {
    if local.port() == 0 || peer.port() == 0 {
        return Err("invalid UDP port 0".to_owned());
    }
    let server_ip = unmap_ip(local.ip());
    let peer_ip = unmap_ip(peer.ip());
    if !server_ip.is_loopback() || !peer_ip.is_loopback() {
        return Err("non-loopback UDP peer rejected".to_owned());
    }
    if server_ip.is_ipv4() != peer_ip.is_ipv4() {
        return Err("mismatched UDP IP family".to_owned());
    }
    if server_ip == peer_ip && local.port() == peer.port() {
        return Err("self-addressed UDP packet rejected".to_owned());
    }
    Ok((server_ip, local.port(), peer_ip, peer.port()))
}

fn parse_proc_net_addr_port(field: &str, is_v6: bool) -> Option<(IpAddr, u16)> {
    let (addr_hex, port_hex) = field.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !is_v6 {
        if addr_hex.len() != 8 {
            return None;
        }
        let word = u32::from_str_radix(addr_hex, 16).ok()?;
        let octets = word.to_ne_bytes();
        Some((IpAddr::V4(Ipv4Addr::from(octets)), port))
    } else {
        if addr_hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let word = u32::from_str_radix(&addr_hex[i * 8..(i + 1) * 8], 16).ok()?;
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
        }
        Some((unmap_ip(IpAddr::V6(Ipv6Addr::from(bytes))), port))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcNetTcpMatch<'a> {
    NotFound,
    Found { uid: u32, inode: &'a str },
    AmbiguousOrMalformed,
}

fn scan_proc_net_tcp_peer_uid<'a>(
    content: &'a str,
    is_v6: bool,
    peer_ip: IpAddr,
    peer_port: u16,
    server_ip: IpAddr,
    server_port: u16,
) -> ProcNetTcpMatch<'a> {
    let mut matched: Option<(u32, &'a str)> = None;
    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if idx == 0 && line.starts_with("sl") {
            continue;
        }
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        // State 01 == TCP_ESTABLISHED
        if fields[3] != "01" {
            continue;
        }
        let Some((loc_ip, loc_port)) = parse_proc_net_addr_port(fields[1], is_v6) else {
            return ProcNetTcpMatch::AmbiguousOrMalformed;
        };
        if loc_port != peer_port || loc_ip != peer_ip {
            continue;
        }
        let Some((rem_ip, rem_port)) = parse_proc_net_addr_port(fields[2], is_v6) else {
            return ProcNetTcpMatch::AmbiguousOrMalformed;
        };
        if rem_port != server_port || rem_ip != server_ip {
            continue;
        }
        let Ok(uid) = fields[7].parse::<u32>() else {
            return ProcNetTcpMatch::AmbiguousOrMalformed;
        };
        let inode = fields[9];
        if let Some((prev_uid, prev_inode)) = matched {
            // Linux seq_file can emit the identical socket twice during hash-table churn;
            // reject any differing UID or inode fail-closed.
            if uid == prev_uid && !inode.is_empty() && inode != "0" && inode == prev_inode {
                continue;
            }
            return ProcNetTcpMatch::AmbiguousOrMalformed;
        }
        matched = Some((uid, inode));
    }
    match matched {
        Some((uid, inode)) => ProcNetTcpMatch::Found { uid, inode },
        None => ProcNetTcpMatch::NotFound,
    }
}

/// Parses Linux `/proc/net/tcp` or `/proc/net/tcp6` content and returns the owning UID for
/// the ESTABLISHED (`01`) client socket matching `(local == peer_ip:peer_port,
/// remote == server_ip:server_port)`.
///
/// Fails closed (`None`) if missing, malformed, or ambiguously duplicated across UIDs/inodes.
pub fn parse_proc_net_tcp_peer_uid(
    content: &str,
    is_v6: bool,
    peer_ip: IpAddr,
    peer_port: u16,
    server_ip: IpAddr,
    server_port: u16,
) -> Option<u32> {
    match scan_proc_net_tcp_peer_uid(content, is_v6, peer_ip, peer_port, server_ip, server_port) {
        ProcNetTcpMatch::Found { uid, .. } => Some(uid),
        ProcNetTcpMatch::NotFound | ProcNetTcpMatch::AmbiguousOrMalformed => None,
    }
}

/// Resolves a Linux loopback TCP peer UID across `/proc/net/tcp` and optional `/proc/net/tcp6`
/// (supporting dual-stack `AF_INET6` clients connecting to IPv4-mapped `::ffff:127.0.0.1`),
/// failing closed on malformed tables, missing sockets, or conflicting UID/inode matches across
/// both tables.
pub fn parse_proc_net_tcp_dual_stack_peer_uid(
    tcp_v4: Option<&str>,
    tcp_v6: Option<&str>,
    peer_ip: IpAddr,
    peer_port: u16,
    server_ip: IpAddr,
    server_port: u16,
) -> Option<u32> {
    let mut combined: Option<(u32, &str)> = None;
    for (table, is_v6) in [(tcp_v4, false), (tcp_v6, true)] {
        let Some(content) = table else {
            continue;
        };
        match scan_proc_net_tcp_peer_uid(content, is_v6, peer_ip, peer_port, server_ip, server_port)
        {
            ProcNetTcpMatch::NotFound => {}
            ProcNetTcpMatch::AmbiguousOrMalformed => return None,
            ProcNetTcpMatch::Found { uid, inode } => {
                if let Some((prev_uid, prev_inode)) = combined {
                    if uid == prev_uid && !inode.is_empty() && inode != "0" && inode == prev_inode {
                        continue;
                    }
                    return None;
                }
                combined = Some((uid, inode));
            }
        }
    }
    combined.map(|(uid, _)| uid)
}

/// Reports whether a kernel UDP socket bound to `(sock_local_ip, sock_local_port)` with
/// optional connected foreign endpoint `(sock_foreign_ip, sock_foreign_port)` could have
/// sent a datagram from `peer_ip:peer_port` to `server_ip:server_port`.
#[allow(clippy::too_many_arguments)]
pub fn udp_socket_matches_peer(
    sock_local_ip: IpAddr,
    sock_local_port: u16,
    sock_foreign_ip: IpAddr,
    sock_foreign_port: u16,
    server_ip: IpAddr,
    server_port: u16,
    peer_ip: IpAddr,
    peer_port: u16,
) -> bool {
    if sock_local_port != peer_port {
        return false;
    }
    let loc_ip = unmap_ip(sock_local_ip);
    // Client socket may be bound explicitly to peer_ip (e.g. 127.0.0.1) or wildcard (0.0.0.0 / ::).
    if loc_ip != peer_ip && !loc_ip.is_unspecified() {
        return false;
    }
    if sock_foreign_port == 0 {
        return unmap_ip(sock_foreign_ip).is_unspecified();
    }
    sock_foreign_port == server_port && unmap_ip(sock_foreign_ip) == server_ip
}

/// Parses Linux `/proc/net/udp` or `/proc/net/udp6` content and returns the owning UIDs of
/// EVERY UDP socket that could have sent a datagram from `peer_ip:peer_port` to
/// `server_ip:server_port`. Returns `None` if a matching row is malformed.
pub fn parse_proc_net_udp_peer_uids(
    content: &str,
    is_v6: bool,
    server_ip: IpAddr,
    server_port: u16,
    peer_ip: IpAddr,
    peer_port: u16,
) -> Option<Vec<u32>> {
    let mut uids = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if idx == 0 && line.starts_with("sl") {
            continue;
        }
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        // st=07 (unconnected UDP) or st=01 (connected UDP)
        if fields[3] != "07" && fields[3] != "01" {
            continue;
        }
        let Some((loc_ip, loc_port)) = parse_proc_net_addr_port(fields[1], is_v6) else {
            continue;
        };
        let Some((rem_ip, rem_port)) = parse_proc_net_addr_port(fields[2], is_v6) else {
            continue;
        };
        if !udp_socket_matches_peer(
            loc_ip,
            loc_port,
            rem_ip,
            rem_port,
            server_ip,
            server_port,
            peer_ip,
            peer_port,
        ) {
            continue;
        }
        let uid: u32 = fields[7].parse().ok()?;
        uids.push(uid);
    }
    Some(uids)
}

/// Enforces fail-closed ownership across all matched UDP sockets: at least one matching
/// socket MUST exist, and EVERY matching socket MUST belong strictly to `expected_uid`
/// (defeating multi-UID `SO_REUSEPORT` bindings).
pub fn verify_matching_uids(uids: &[u32], expected_uid: u32) -> Result<(), String> {
    if uids.is_empty() {
        return Err("loopback UDP peer not found in kernel UDP table".to_owned());
    }
    for &uid in uids {
        if uid != expected_uid {
            return Err(format!(
                "loopback UDP peer UID {uid} does not match current UID {expected_uid}"
            ));
        }
    }
    Ok(())
}

// macOS `net.inet.tcp.pcblist64` and `net.inet.udp.pcblist64` binary layout constants
// (`#pragma pack(4)`, ABI-identical on darwin/arm64 and darwin/amd64 from XNU
// `<netinet/in_pcb.h>`, `<netinet/tcp_var.h>`, `<netinet/tcp_fsm.h>`, `<sys/socketvar.h>`).
const DARWIN_XINPGEN_MIN_LEN: usize = 24;
const DARWIN_XTCPCB64_MIN_LEN: usize = 472;
const DARWIN_TCP_OFF_INP_FPORT: usize = 20;
const DARWIN_TCP_OFF_INP_LPORT: usize = 22;
const DARWIN_TCP_OFF_INP_VFLAG: usize = 96;
const DARWIN_TCP_OFF_INP_FADDR6: usize = 100;
const DARWIN_TCP_OFF_INP_FADDR4: usize = 112;
const DARWIN_TCP_OFF_INP_LADDR6: usize = 116;
const DARWIN_TCP_OFF_INP_LADDR4: usize = 128;
const DARWIN_TCP_OFF_XSO_SO: usize = 152;
const DARWIN_TCP_OFF_SO_UID: usize = 252;
const DARWIN_TCP_OFF_T_STATE: usize = 292;

const DARWIN_XINPCB64_MIN_LEN: usize = 260;
const DARWIN_UDP_OFF_INP_FPORT: usize = 16;
const DARWIN_UDP_OFF_INP_LPORT: usize = 18;
const DARWIN_UDP_OFF_INP_VFLAG: usize = 92;
const DARWIN_UDP_OFF_INP_FADDR6: usize = 96;
const DARWIN_UDP_OFF_INP_FADDR4: usize = 108;
const DARWIN_UDP_OFF_INP_LADDR6: usize = 112;
const DARWIN_UDP_OFF_INP_LADDR4: usize = 124;
const DARWIN_UDP_OFF_SO_UID: usize = 248;

const DARWIN_INP_IPV4: u8 = 0x1;
const DARWIN_INP_IPV6: u8 = 0x2;
const DARWIN_TCPS_ESTABLISHED: u32 = 4;

fn read_u16_be(buf: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_be_bytes(bytes))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let bytes: [u8; 8] = buf.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

/// Detailed error returned when parsing raw macOS `pcblist64` binary tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DarwinPcbParseError {
    /// Buffer shorter than the leading `xinpgen` header.
    TooShort,
    /// Leading `xinpgen` header length is smaller than 24 bytes or exceeds the buffer.
    MalformedHeader,
    /// A record length is smaller than `xinpgen` (24 bytes).
    InvalidRecordLen,
    /// A record extends past the end of the buffer, or partial trailing bytes remain.
    Truncated,
    /// Kernel returned header + terminator with zero PCB records (e.g. macOS 27 caller filtering).
    ZeroRecords,
    /// Buffer ended without a trailing `xinpgen` terminator record.
    MissingTerminator,
    /// Multiple distinct sockets or UIDs matched the same TCP 4-tuple.
    Ambiguous,
    /// Table parsed cleanly with records, but no matching socket was found.
    NotFound,
}

impl fmt::Display for DarwinPcbParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::TooShort => "kernel pcblist64 buffer too short",
            Self::MalformedHeader => "kernel pcblist64 header length is malformed",
            Self::InvalidRecordLen => "kernel pcblist64 record length is invalid",
            Self::Truncated => "kernel pcblist64 buffer is truncated",
            Self::ZeroRecords => "kernel pcblist64 returned zero records",
            Self::MissingTerminator => "kernel pcblist64 missing trailing terminator",
            Self::Ambiguous => "kernel pcblist64 matched ambiguous sockets",
            Self::NotFound => "loopback peer not found in kernel pcblist64 table",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for DarwinPcbParseError {}

/// Parses raw bytes from macOS `sysctl -b net.inet.tcp.pcblist64` and returns `so_uid`
/// for the ESTABLISHED client TCP socket matching `(local == peer_ip:peer_port,
/// foreign == server_ip:server_port)`, reporting a structured [`DarwinPcbParseError`]
/// on failure.
pub fn parse_darwin_tcp_pcblist64_detailed(
    buf: &[u8],
    peer_ip: IpAddr,
    peer_port: u16,
    server_ip: IpAddr,
    server_port: u16,
) -> Result<u32, DarwinPcbParseError> {
    if buf.len() < DARWIN_XINPGEN_MIN_LEN {
        return Err(DarwinPcbParseError::TooShort);
    }
    let head_len = read_u32_le(buf, 0).ok_or(DarwinPcbParseError::TooShort)? as usize;
    if head_len < DARWIN_XINPGEN_MIN_LEN || head_len > buf.len() {
        return Err(DarwinPcbParseError::MalformedHeader);
    }

    let mut matched: Option<(u32, u64)> = None;
    let mut record_count = 0usize;
    let mut saw_terminator = false;
    let mut off = head_len;
    let total = buf.len();

    while off.saturating_add(DARWIN_XINPGEN_MIN_LEN) <= total {
        let xlen = read_u32_le(buf, off).ok_or(DarwinPcbParseError::Truncated)? as usize;
        if xlen < DARWIN_XINPGEN_MIN_LEN {
            return Err(DarwinPcbParseError::InvalidRecordLen);
        }
        if xlen == DARWIN_XINPGEN_MIN_LEN {
            // Trailing struct xinpgen terminator.
            saw_terminator = true;
            break;
        }
        if xlen > total - off {
            return Err(DarwinPcbParseError::Truncated);
        }
        record_count += 1;
        if xlen >= DARWIN_XTCPCB64_MIN_LEN {
            let rec = &buf[off..off + xlen];
            let state =
                read_u32_le(rec, DARWIN_TCP_OFF_T_STATE).ok_or(DarwinPcbParseError::Truncated)?;
            if state == DARWIN_TCPS_ESTABLISHED {
                let fport = read_u16_be(rec, DARWIN_TCP_OFF_INP_FPORT)
                    .ok_or(DarwinPcbParseError::Truncated)?;
                let lport = read_u16_be(rec, DARWIN_TCP_OFF_INP_LPORT)
                    .ok_or(DarwinPcbParseError::Truncated)?;
                if lport == peer_port && fport == server_port {
                    let vflag = rec[DARWIN_TCP_OFF_INP_VFLAG];
                    let addrs = if (vflag & DARWIN_INP_IPV4) != 0 {
                        let l4: [u8; 4] = rec
                            [DARWIN_TCP_OFF_INP_LADDR4..DARWIN_TCP_OFF_INP_LADDR4 + 4]
                            .try_into()
                            .map_err(|_| DarwinPcbParseError::Truncated)?;
                        let f4: [u8; 4] = rec
                            [DARWIN_TCP_OFF_INP_FADDR4..DARWIN_TCP_OFF_INP_FADDR4 + 4]
                            .try_into()
                            .map_err(|_| DarwinPcbParseError::Truncated)?;
                        Some((
                            IpAddr::V4(Ipv4Addr::from(l4)),
                            IpAddr::V4(Ipv4Addr::from(f4)),
                        ))
                    } else if (vflag & DARWIN_INP_IPV6) != 0 {
                        let l16: [u8; 16] = rec
                            [DARWIN_TCP_OFF_INP_LADDR6..DARWIN_TCP_OFF_INP_LADDR6 + 16]
                            .try_into()
                            .map_err(|_| DarwinPcbParseError::Truncated)?;
                        let f16: [u8; 16] = rec
                            [DARWIN_TCP_OFF_INP_FADDR6..DARWIN_TCP_OFF_INP_FADDR6 + 16]
                            .try_into()
                            .map_err(|_| DarwinPcbParseError::Truncated)?;
                        Some((
                            unmap_ip(IpAddr::V6(Ipv6Addr::from(l16))),
                            unmap_ip(IpAddr::V6(Ipv6Addr::from(f16))),
                        ))
                    } else {
                        None
                    };
                    if let Some((loc_ip, rem_ip)) = addrs
                        && loc_ip == peer_ip
                        && rem_ip == server_ip
                    {
                        let uid = read_u32_le(rec, DARWIN_TCP_OFF_SO_UID)
                            .ok_or(DarwinPcbParseError::Truncated)?;
                        let so_ptr = read_u64_le(rec, DARWIN_TCP_OFF_XSO_SO)
                            .ok_or(DarwinPcbParseError::Truncated)?;
                        if let Some((prev_uid, prev_so)) = matched {
                            if uid == prev_uid && so_ptr != 0 && so_ptr == prev_so {
                                off += xlen;
                                continue;
                            }
                            return Err(DarwinPcbParseError::Ambiguous);
                        }
                        matched = Some((uid, so_ptr));
                    }
                }
            }
        }
        off += xlen;
    }

    if !saw_terminator {
        return Err(if off < total {
            DarwinPcbParseError::Truncated
        } else {
            DarwinPcbParseError::MissingTerminator
        });
    }
    if record_count == 0 {
        return Err(DarwinPcbParseError::ZeroRecords);
    }

    matched
        .map(|(uid, _)| uid)
        .ok_or(DarwinPcbParseError::NotFound)
}

/// Parses raw bytes from macOS `sysctl -b net.inet.tcp.pcblist64` and returns `so_uid`
/// for the ESTABLISHED client TCP socket matching `(local == peer_ip:peer_port,
/// foreign == server_ip:server_port)`.
pub fn parse_darwin_tcp_pcblist64(
    buf: &[u8],
    peer_ip: IpAddr,
    peer_port: u16,
    server_ip: IpAddr,
    server_port: u16,
) -> Option<u32> {
    parse_darwin_tcp_pcblist64_detailed(buf, peer_ip, peer_port, server_ip, server_port).ok()
}

/// Parses raw bytes from macOS `sysctl -b net.inet.udp.pcblist64` and returns `so_uid`
/// for EVERY matching UDP PCB that could have sent a datagram from `peer_ip:peer_port`
/// to `server_ip:server_port`, reporting a structured [`DarwinPcbParseError`] on failure.
pub fn parse_darwin_udp_pcblist64_detailed(
    buf: &[u8],
    server_ip: IpAddr,
    server_port: u16,
    peer_ip: IpAddr,
    peer_port: u16,
) -> Result<Vec<u32>, DarwinPcbParseError> {
    if buf.len() < DARWIN_XINPGEN_MIN_LEN {
        return Err(DarwinPcbParseError::TooShort);
    }
    let head_len = read_u32_le(buf, 0).ok_or(DarwinPcbParseError::TooShort)? as usize;
    if head_len < DARWIN_XINPGEN_MIN_LEN || head_len > buf.len() {
        return Err(DarwinPcbParseError::MalformedHeader);
    }

    let mut uids = Vec::new();
    let mut record_count = 0usize;
    let mut saw_terminator = false;
    let mut off = head_len;
    let total = buf.len();

    while off.saturating_add(DARWIN_XINPGEN_MIN_LEN) <= total {
        let xlen = read_u32_le(buf, off).ok_or(DarwinPcbParseError::Truncated)? as usize;
        if xlen < DARWIN_XINPGEN_MIN_LEN {
            return Err(DarwinPcbParseError::InvalidRecordLen);
        }
        if xlen == DARWIN_XINPGEN_MIN_LEN {
            saw_terminator = true;
            break;
        }
        if xlen > total - off {
            return Err(DarwinPcbParseError::Truncated);
        }
        record_count += 1;
        if xlen >= DARWIN_XINPCB64_MIN_LEN {
            let rec = &buf[off..off + xlen];
            let fport =
                read_u16_be(rec, DARWIN_UDP_OFF_INP_FPORT).ok_or(DarwinPcbParseError::Truncated)?;
            let lport =
                read_u16_be(rec, DARWIN_UDP_OFF_INP_LPORT).ok_or(DarwinPcbParseError::Truncated)?;
            if lport == peer_port {
                let vflag = rec[DARWIN_UDP_OFF_INP_VFLAG];
                let addrs = if (vflag & DARWIN_INP_IPV4) != 0 {
                    let l4: [u8; 4] = rec[DARWIN_UDP_OFF_INP_LADDR4..DARWIN_UDP_OFF_INP_LADDR4 + 4]
                        .try_into()
                        .map_err(|_| DarwinPcbParseError::Truncated)?;
                    let f4: [u8; 4] = rec[DARWIN_UDP_OFF_INP_FADDR4..DARWIN_UDP_OFF_INP_FADDR4 + 4]
                        .try_into()
                        .map_err(|_| DarwinPcbParseError::Truncated)?;
                    Some((
                        IpAddr::V4(Ipv4Addr::from(l4)),
                        IpAddr::V4(Ipv4Addr::from(f4)),
                    ))
                } else if (vflag & DARWIN_INP_IPV6) != 0 {
                    let l16: [u8; 16] = rec
                        [DARWIN_UDP_OFF_INP_LADDR6..DARWIN_UDP_OFF_INP_LADDR6 + 16]
                        .try_into()
                        .map_err(|_| DarwinPcbParseError::Truncated)?;
                    let f16: [u8; 16] = rec
                        [DARWIN_UDP_OFF_INP_FADDR6..DARWIN_UDP_OFF_INP_FADDR6 + 16]
                        .try_into()
                        .map_err(|_| DarwinPcbParseError::Truncated)?;
                    Some((
                        unmap_ip(IpAddr::V6(Ipv6Addr::from(l16))),
                        unmap_ip(IpAddr::V6(Ipv6Addr::from(f16))),
                    ))
                } else {
                    None
                };
                if let Some((loc_ip, rem_ip)) = addrs
                    && udp_socket_matches_peer(
                        loc_ip,
                        lport,
                        rem_ip,
                        fport,
                        server_ip,
                        server_port,
                        peer_ip,
                        peer_port,
                    )
                {
                    let uid = read_u32_le(rec, DARWIN_UDP_OFF_SO_UID)
                        .ok_or(DarwinPcbParseError::Truncated)?;
                    uids.push(uid);
                }
            }
        }
        off += xlen;
    }

    if !saw_terminator {
        return Err(if off < total {
            DarwinPcbParseError::Truncated
        } else {
            DarwinPcbParseError::MissingTerminator
        });
    }
    if record_count == 0 {
        return Err(DarwinPcbParseError::ZeroRecords);
    }
    if uids.is_empty() {
        return Err(DarwinPcbParseError::NotFound);
    }
    Ok(uids)
}

/// Parses raw bytes from macOS `sysctl -b net.inet.udp.pcblist64` and returns `so_uid`
/// for EVERY matching UDP PCB that could have sent a datagram from `peer_ip:peer_port`
/// to `server_ip:server_port`. Fails closed (`None`) if truncated or missing terminator.
pub fn parse_darwin_udp_pcblist64(
    buf: &[u8],
    server_ip: IpAddr,
    server_port: u16,
    peer_ip: IpAddr,
    peer_port: u16,
) -> Option<Vec<u32>> {
    match parse_darwin_udp_pcblist64_detailed(buf, server_ip, server_port, peer_ip, peer_port) {
        Ok(uids) => Some(uids),
        Err(DarwinPcbParseError::NotFound) => Some(Vec::new()),
        Err(_) => None,
    }
}

#[cfg(target_os = "macos")]
fn map_darwin_lookup_error(proto: &str, err: hogman_darwin_proc::LookupError) -> String {
    match err {
        hogman_darwin_proc::LookupError::NotFound => {
            format!("loopback {proto} peer not found among same-UID processes")
        }
        hogman_darwin_proc::LookupError::SharedPortOptions => {
            format!(
                "loopback {proto} peer rejected: matching same-UID socket enables SO_REUSEPORT/SO_REUSEADDR"
            )
        }
        hogman_darwin_proc::LookupError::ZeroPids => {
            format!("loopback {proto} peer verification failed: libproc zero PIDs")
        }
        hogman_darwin_proc::LookupError::BudgetExceeded => {
            format!("loopback {proto} peer verification failed: libproc scan budget exceeded")
        }
        hogman_darwin_proc::LookupError::SyscallFailed(call) => {
            format!("loopback {proto} peer verification failed: libproc syscall error ({call})")
        }
    }
}

/// Resolves macOS loopback UDP peer ownership from a `net.inet.udp.pcblist64` buffer,
/// preserving the full all-UIDs check whenever `pcblist64` returns records (macOS <= 26)
/// and invoking `libproc_fallback` strictly on [`DarwinPcbParseError::ZeroRecords`]
/// (macOS 27+ caller filtering).
#[cfg(any(target_os = "macos", test))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_darwin_udp_pcblist_with_zero_records_fallback<F>(
    buf: &[u8],
    my_uid: u32,
    server_ip: IpAddr,
    server_port: u16,
    peer_ip: IpAddr,
    peer_port: u16,
    libproc_fallback: F,
) -> Result<(), String>
where
    F: FnOnce() -> Result<(), String>,
{
    match parse_darwin_udp_pcblist64_detailed(buf, server_ip, server_port, peer_ip, peer_port) {
        Ok(uids) => verify_matching_uids(&uids, my_uid),
        Err(DarwinPcbParseError::ZeroRecords) => {
            tracing::debug!(
                "kernel udp pcblist64 returned zero records; verifying loopback UDP peer via bounded same-UID libproc"
            );
            libproc_fallback()
        }
        Err(DarwinPcbParseError::NotFound) => {
            Err("loopback UDP peer not found in kernel UDP PCB table".to_owned())
        }
        Err(err) => Err(format!("failed parsing kernel UDP PCB table: {err}")),
    }
}

/// Verifies that the remote loopback TCP client (`peer`) connected to our listener (`local`)
/// belongs strictly to the current OS user (Unix UID or Windows user SID), failing closed
/// otherwise.
pub fn verify_loopback_tcp_peer_uid(peer: SocketAddr, local: SocketAddr) -> Result<(), String> {
    let (peer_ip, peer_port, server_ip, server_port) = parse_loopback_tcp_tuple(peer, local)?;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let my_uid = current_uid()?;

    #[cfg(target_os = "linux")]
    {
        let (v4_content, v6_content) = if peer_ip.is_ipv4() {
            let v4 = std::fs::read_to_string("/proc/net/tcp")
                .map_err(|err| format!("failed reading /proc/net/tcp: {err}"))?;
            // Also inspect /proc/net/tcp6 for dual-stack AF_INET6 clients dialing IPv4-mapped
            // `::ffff:127.0.0.1` sockets, ignoring NotFound when IPv6 is disabled in the kernel.
            let v6 = match std::fs::read_to_string("/proc/net/tcp6") {
                Ok(content) => Some(content),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(err) => return Err(format!("failed reading /proc/net/tcp6: {err}")),
            };
            (Some(v4), v6)
        } else {
            let v6 = std::fs::read_to_string("/proc/net/tcp6")
                .map_err(|err| format!("failed reading /proc/net/tcp6: {err}"))?;
            (None, Some(v6))
        };
        let Some(peer_uid) = parse_proc_net_tcp_dual_stack_peer_uid(
            v4_content.as_deref(),
            v6_content.as_deref(),
            peer_ip,
            peer_port,
            server_ip,
            server_port,
        ) else {
            return Err("loopback TCP peer not found in kernel TCP table".to_owned());
        };
        if peer_uid != my_uid {
            return Err(format!(
                "loopback TCP peer UID {peer_uid} does not match current UID {my_uid}"
            ));
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    {
        hogman_darwin_proc::verify_same_uid_tcp_peer(
            my_uid,
            peer_ip,
            peer_port,
            server_ip,
            server_port,
            hogman_darwin_proc::ScanLimits::default(),
        )
        .map_err(|err| map_darwin_lookup_error("TCP", err))
    }

    #[cfg(windows)]
    {
        hogman_win_proc::verify_same_user_tcp_peer(peer_ip, peer_port, server_ip, server_port)
            .map_err(|err| format!("loopback TCP peer SID verification failed: {err}"))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (peer_ip, peer_port, server_ip, server_port);
        Err("loopback TCP peer UID verification is unsupported on this OS".to_owned())
    }
}

/// Verifies that every local UDP socket capable of sending from `peer` to `local` belongs
/// strictly to the current OS user (Unix UID or Windows user SID), failing closed otherwise.
///
/// On Windows, `MIB_UDPROW_OWNER_PID` / `MIB_UDP6ROW_OWNER_PID` expose no remote endpoint, so
/// per-datagram verification is weaker than TCP's exact 4-tuple check: it proves that at least
/// one local socket is bound to `(peer_ip | wildcard, peer_port)` and every matching socket
/// belongs to the current user SID.
pub fn verify_loopback_udp_peer_uid(local: SocketAddr, peer: SocketAddr) -> Result<(), String> {
    let (server_ip, server_port, peer_ip, peer_port) = parse_loopback_udp_tuple(local, peer)?;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let my_uid = current_uid()?;

    #[cfg(target_os = "linux")]
    {
        let mut all_uids = Vec::new();
        if peer_ip.is_ipv4() {
            let v4 = std::fs::read_to_string("/proc/net/udp")
                .map_err(|err| format!("failed reading /proc/net/udp: {err}"))?;
            let u4 = parse_proc_net_udp_peer_uids(
                &v4,
                false,
                server_ip,
                server_port,
                peer_ip,
                peer_port,
            )
            .ok_or_else(|| "malformed /proc/net/udp table".to_owned())?;
            all_uids.extend(u4);

            // Also inspect /proc/net/udp6 for dual-stack :: sockets sending to IPv4 loopback.
            match std::fs::read_to_string("/proc/net/udp6") {
                Ok(v6) => {
                    let u6 = parse_proc_net_udp_peer_uids(
                        &v6,
                        true,
                        server_ip,
                        server_port,
                        peer_ip,
                        peer_port,
                    )
                    .ok_or_else(|| "malformed /proc/net/udp6 table".to_owned())?;
                    all_uids.extend(u6);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(format!("failed reading /proc/net/udp6: {err}")),
            }
        } else {
            let v6 = std::fs::read_to_string("/proc/net/udp6")
                .map_err(|err| format!("failed reading /proc/net/udp6: {err}"))?;
            let u6 =
                parse_proc_net_udp_peer_uids(&v6, true, server_ip, server_port, peer_ip, peer_port)
                    .ok_or_else(|| "malformed /proc/net/udp6 table".to_owned())?;
            all_uids.extend(u6);
        }
        verify_matching_uids(&all_uids, my_uid)
    }

    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("/usr/sbin/sysctl")
            .args(["-b", "net.inet.udp.pcblist64"])
            .output()
            .map_err(|err| {
                format!("failed executing /usr/sbin/sysctl net.inet.udp.pcblist64: {err}")
            })?;
        if !out.status.success() {
            return Err(format!(
                "sysctl net.inet.udp.pcblist64 failed with status {}",
                out.status
            ));
        }
        verify_darwin_udp_pcblist_with_zero_records_fallback(
            &out.stdout,
            my_uid,
            server_ip,
            server_port,
            peer_ip,
            peer_port,
            || {
                hogman_darwin_proc::verify_same_uid_udp_peer(
                    my_uid,
                    server_ip,
                    server_port,
                    peer_ip,
                    peer_port,
                    hogman_darwin_proc::ScanLimits::default(),
                )
                .map_err(|err| map_darwin_lookup_error("UDP", err))
            },
        )
    }

    #[cfg(windows)]
    {
        hogman_win_proc::verify_same_user_udp_peer(server_ip, server_port, peer_ip, peer_port)
            .map_err(|err| format!("loopback UDP peer SID verification failed: {err}"))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (server_ip, server_port, peer_ip, peer_port);
        Err("loopback UDP peer UID verification is unsupported on this OS".to_owned())
    }
}

/// Async wrapper running [`verify_loopback_tcp_peer_uid`] on Tokio's blocking pool so
/// kernel table inspection never blocks Tokio worker threads.
pub async fn verify_loopback_tcp_peer_uid_async(
    peer: SocketAddr,
    local: SocketAddr,
) -> Result<(), String> {
    tokio::task::spawn_blocking(move || verify_loopback_tcp_peer_uid(peer, local))
        .await
        .map_err(|err| format!("peer UID verification task failed: {err}"))?
}

/// Async wrapper running [`verify_loopback_udp_peer_uid`] on Tokio's blocking pool.
pub async fn verify_loopback_udp_peer_uid_async(
    local: SocketAddr,
    peer: SocketAddr,
) -> Result<(), String> {
    tokio::task::spawn_blocking(move || verify_loopback_udp_peer_uid(local, peer))
        .await
        .map_err(|err| format!("UDP peer UID verification task failed: {err}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc_ipv4_hex(ip: Ipv4Addr) -> String {
        let word = u32::from_ne_bytes(ip.octets());
        format!("{word:08X}")
    }

    fn proc_ipv6_hex(ip: Ipv6Addr) -> String {
        let octets = ip.octets();
        let mut out = String::with_capacity(32);
        for chunk in octets.chunks_exact(4) {
            let word = u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            out.push_str(&format!("{word:08X}"));
        }
        out
    }

    fn build_darwin_tcp_pcblist(records: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0u8; DARWIN_XINPGEN_MIN_LEN];
        out[0..4].copy_from_slice(&(DARWIN_XINPGEN_MIN_LEN as u32).to_le_bytes());
        for rec in records {
            out.extend_from_slice(rec);
        }
        let mut trailer = vec![0u8; DARWIN_XINPGEN_MIN_LEN];
        trailer[0..4].copy_from_slice(&(DARWIN_XINPGEN_MIN_LEN as u32).to_le_bytes());
        out.extend_from_slice(&trailer);
        out
    }

    fn make_darwin_tcp_v4_record(
        local_ip: Ipv4Addr,
        local_port: u16,
        foreign_ip: Ipv4Addr,
        foreign_port: u16,
        state: u32,
        uid: u32,
        so_ptr: u64,
    ) -> Vec<u8> {
        let mut rec = vec![0u8; DARWIN_XTCPCB64_MIN_LEN];
        rec[0..4].copy_from_slice(&(DARWIN_XTCPCB64_MIN_LEN as u32).to_le_bytes());
        rec[DARWIN_TCP_OFF_INP_FPORT..DARWIN_TCP_OFF_INP_FPORT + 2]
            .copy_from_slice(&foreign_port.to_be_bytes());
        rec[DARWIN_TCP_OFF_INP_LPORT..DARWIN_TCP_OFF_INP_LPORT + 2]
            .copy_from_slice(&local_port.to_be_bytes());
        rec[DARWIN_TCP_OFF_INP_VFLAG] = DARWIN_INP_IPV4;
        rec[DARWIN_TCP_OFF_INP_FADDR4..DARWIN_TCP_OFF_INP_FADDR4 + 4]
            .copy_from_slice(&foreign_ip.octets());
        rec[DARWIN_TCP_OFF_INP_LADDR4..DARWIN_TCP_OFF_INP_LADDR4 + 4]
            .copy_from_slice(&local_ip.octets());
        rec[DARWIN_TCP_OFF_XSO_SO..DARWIN_TCP_OFF_XSO_SO + 8]
            .copy_from_slice(&so_ptr.to_le_bytes());
        rec[DARWIN_TCP_OFF_SO_UID..DARWIN_TCP_OFF_SO_UID + 4].copy_from_slice(&uid.to_le_bytes());
        rec[DARWIN_TCP_OFF_T_STATE..DARWIN_TCP_OFF_T_STATE + 4]
            .copy_from_slice(&state.to_le_bytes());
        rec
    }

    fn make_darwin_udp_v4_record(
        local_ip: Ipv4Addr,
        local_port: u16,
        foreign_ip: Ipv4Addr,
        foreign_port: u16,
        uid: u32,
    ) -> Vec<u8> {
        let mut rec = vec![0u8; DARWIN_XINPCB64_MIN_LEN];
        rec[0..4].copy_from_slice(&(DARWIN_XINPCB64_MIN_LEN as u32).to_le_bytes());
        rec[DARWIN_UDP_OFF_INP_FPORT..DARWIN_UDP_OFF_INP_FPORT + 2]
            .copy_from_slice(&foreign_port.to_be_bytes());
        rec[DARWIN_UDP_OFF_INP_LPORT..DARWIN_UDP_OFF_INP_LPORT + 2]
            .copy_from_slice(&local_port.to_be_bytes());
        rec[DARWIN_UDP_OFF_INP_VFLAG] = DARWIN_INP_IPV4;
        rec[DARWIN_UDP_OFF_INP_FADDR4..DARWIN_UDP_OFF_INP_FADDR4 + 4]
            .copy_from_slice(&foreign_ip.octets());
        rec[DARWIN_UDP_OFF_INP_LADDR4..DARWIN_UDP_OFF_INP_LADDR4 + 4]
            .copy_from_slice(&local_ip.octets());
        rec[DARWIN_UDP_OFF_SO_UID..DARWIN_UDP_OFF_SO_UID + 4].copy_from_slice(&uid.to_le_bytes());
        rec
    }

    #[test]
    fn proc_net_tcp_parser_matches_same_uid_rejects_other_uid_and_missing() {
        let lo = proc_ipv4_hex(Ipv4Addr::LOCALHOST);
        let peer_port: u16 = 54321;
        let server_port: u16 = 8080;
        let table = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
               0: {lo}:{peer_port:04X} {lo}:{server_port:04X} 01 00000000:00000000 00:00000000 00000000  1000        0 998877\n\
               1: {lo}:{server_port:04X} {lo}:{peer_port:04X} 01 00000000:00000000 00:00000000 00000000  2000        0 998878\n"
        );

        let uid = parse_proc_net_tcp_peer_uid(
            &table,
            false,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            peer_port,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            server_port,
        );
        assert_eq!(uid, Some(1000));

        // Missing socket fails closed.
        let missing = parse_proc_net_tcp_peer_uid(
            &table,
            false,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            55555,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            server_port,
        );
        assert_eq!(missing, None);

        // Conflicting duplicate UID fails closed.
        let ambiguous = format!(
            "{table}   2: {lo}:{peer_port:04X} {lo}:{server_port:04X} 01 00000000:00000000 00:00000000 00000000  1001        0 998879\n"
        );
        assert_eq!(
            parse_proc_net_tcp_peer_uid(
                &ambiguous,
                false,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                peer_port,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                server_port,
            ),
            None
        );
    }

    #[test]
    fn cc16_proc_net_tcp_dual_stack_ipv4_mapped_tcp6_and_conflict_rejection() {
        let lo4 = proc_ipv4_hex(Ipv4Addr::LOCALHOST);
        let lo4_mapped_v6 = proc_ipv6_hex(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        let lo6 = proc_ipv6_hex(Ipv6Addr::LOCALHOST);
        let peer_port: u16 = 54321;
        let server_port: u16 = 8080;
        let header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

        let empty_v4 = header.to_owned();
        let v6_mapped_1000 = format!(
            "{header}   0: {lo4_mapped_v6}:{peer_port:04X} {lo4_mapped_v6}:{server_port:04X} 01 00000000:00000000 00:00000000 00000000  1000        0 555001\n"
        );

        // Dual-stack AF_INET6 client dialing `::ffff:127.0.0.1` has no entry in `/proc/net/tcp`
        // and MUST resolve cleanly from `/proc/net/tcp6`.
        assert_eq!(
            parse_proc_net_tcp_dual_stack_peer_uid(
                Some(&empty_v4),
                Some(&v6_mapped_1000),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                peer_port,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                server_port,
            ),
            Some(1000)
        );

        // Conflicting UID across `/proc/net/tcp` (1000) and `/proc/net/tcp6` (1001) MUST fail closed.
        let v4_1000 = format!(
            "{header}   0: {lo4}:{peer_port:04X} {lo4}:{server_port:04X} 01 00000000:00000000 00:00000000 00000000  1000        0 444001\n"
        );
        let v6_mapped_1001 = format!(
            "{header}   0: {lo4_mapped_v6}:{peer_port:04X} {lo4_mapped_v6}:{server_port:04X} 01 00000000:00000000 00:00000000 00000000  1001        0 555002\n"
        );
        assert_eq!(
            parse_proc_net_tcp_dual_stack_peer_uid(
                Some(&v4_1000),
                Some(&v6_mapped_1001),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                peer_port,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                server_port,
            ),
            None
        );

        // Same UID with differing inode across both tables also fails closed.
        assert_eq!(
            parse_proc_net_tcp_dual_stack_peer_uid(
                Some(&v4_1000),
                Some(&v6_mapped_1000),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                peer_port,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                server_port,
            ),
            None
        );

        // Ambiguous conflict inside `/proc/net/tcp` MUST NOT be masked by `/proc/net/tcp6`.
        let v4_ambiguous = format!(
            "{v4_1000}   1: {lo4}:{peer_port:04X} {lo4}:{server_port:04X} 01 00000000:00000000 00:00000000 00000000  1001        0 444002\n"
        );
        assert_eq!(
            parse_proc_net_tcp_dual_stack_peer_uid(
                Some(&v4_ambiguous),
                Some(&v6_mapped_1000),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                peer_port,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                server_port,
            ),
            None
        );

        // IPv6 disabled (`tcp_v6 == None`) falls back cleanly to `/proc/net/tcp`.
        assert_eq!(
            parse_proc_net_tcp_dual_stack_peer_uid(
                Some(&v4_1000),
                None,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                peer_port,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                server_port,
            ),
            Some(1000)
        );

        // Native IPv6 `::1` peer resolves from `/proc/net/tcp6` alone.
        let v6_native = format!(
            "{header}   0: {lo6}:{peer_port:04X} {lo6}:{server_port:04X} 01 00000000:00000000 00:00000000 00000000  1000        0 666001\n"
        );
        assert_eq!(
            parse_proc_net_tcp_dual_stack_peer_uid(
                None,
                Some(&v6_native),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                peer_port,
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                server_port,
            ),
            Some(1000)
        );
    }

    #[test]
    fn proc_net_udp_parser_handles_same_uid_and_rejects_reuseport_other_uid() {
        let lo = proc_ipv4_hex(Ipv4Addr::LOCALHOST);
        let any = proc_ipv4_hex(Ipv4Addr::UNSPECIFIED);
        let peer_port: u16 = 40000;
        let server_port: u16 = 2456;

        let single_ok = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
               0: {any}:{peer_port:04X} {any}:0000 07 00000000:00000000 00:00000000 00000000  1000        0 12345\n"
        );
        let uids = parse_proc_net_udp_peer_uids(
            &single_ok,
            false,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            server_port,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            peer_port,
        )
        .unwrap();
        assert!(verify_matching_uids(&uids, 1000).is_ok());
        assert!(verify_matching_uids(&uids, 2000).is_err());

        // Multi-UID SO_REUSEPORT attack: one socket owned by 1000, another by 1001 -> MUST FAIL CLOSED!
        let mixed = format!(
            "{single_ok}   1: {lo}:{peer_port:04X} {any}:0000 07 00000000:00000000 00:00000000 00000000  1001        0 12346\n"
        );
        let mixed_uids = parse_proc_net_udp_peer_uids(
            &mixed,
            false,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            server_port,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            peer_port,
        )
        .unwrap();
        assert!(verify_matching_uids(&mixed_uids, 1000).is_err());

        // Missing entry fails closed.
        assert!(verify_matching_uids(&[], 1000).is_err());
    }

    #[test]
    fn darwin_pcblist64_tcp_and_udp_parsers_verify_uid_and_fail_closed() {
        let peer_port: u16 = 51234;
        let server_port: u16 = 12345;
        let tcp_rec = make_darwin_tcp_v4_record(
            Ipv4Addr::LOCALHOST,
            peer_port,
            Ipv4Addr::LOCALHOST,
            server_port,
            DARWIN_TCPS_ESTABLISHED,
            501,
            0xdead_beef,
        );
        let tcp_buf = build_darwin_tcp_pcblist(&[tcp_rec]);
        assert_eq!(
            parse_darwin_tcp_pcblist64(
                &tcp_buf,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                peer_port,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                server_port,
            ),
            Some(501)
        );
        // Non-matching port returns None.
        assert_eq!(
            parse_darwin_tcp_pcblist64(
                &tcp_buf,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                51235,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                server_port,
            ),
            None
        );

        let udp_rec_ok = make_darwin_udp_v4_record(
            Ipv4Addr::UNSPECIFIED,
            peer_port,
            Ipv4Addr::UNSPECIFIED,
            0,
            501,
        );
        let udp_buf = build_darwin_tcp_pcblist(&[udp_rec_ok]);
        let uids = parse_darwin_udp_pcblist64(
            &udp_buf,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            server_port,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            peer_port,
        )
        .unwrap();
        assert!(verify_matching_uids(&uids, 501).is_ok());
        assert!(verify_matching_uids(&uids, 502).is_err());

        // Truncated UDP buffer without trailing xinpgen terminator fails closed.
        let truncated = &udp_buf[..udp_buf.len() - DARWIN_XINPGEN_MIN_LEN];
        assert!(
            parse_darwin_udp_pcblist64(
                truncated,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                server_port,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                peer_port,
            )
            .is_none()
        );
        assert_eq!(
            parse_darwin_udp_pcblist64_detailed(
                truncated,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                server_port,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                peer_port,
            ),
            Err(DarwinPcbParseError::MissingTerminator)
        );
    }

    #[test]
    fn darwin_pcblist64_captured_macos27_blob_and_zero_records_error() {
        // Captured loopback-only 992-byte macOS 27.2.1 `net.inet.tcp.pcblist64` table
        // containing both ends of 127.0.0.1:54186 <-> 127.0.0.1:54185 (UID 501).
        const CAPTURED_BLOB_B64: &str = "GAAAADMAAABXZQEAAAAAAP8ZBQAAAAAA2AEAAAAAAAAAAAAAAAAAAAAAAADTqtOpAAAAAAAAAAAAAAAAAAAAAPnL4MZjWoQMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABXZQEAAAAAAAAAgAAAAgsAAUAAAAAAAAAAAAAAAAAAAH8AAAEAAAAAAAAAAAAAAAB/AAABAAAAAAAAAAAAAAAAAAAAAGwAAACy2DzfzUnxJgEAAAAAAAIAZ0ooupkDPscGAAAAAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAALgGAgAAAAAAwDUQAAEAAAAEBAAAAAAAALgGAgAAAAAAwDUQAAAIAAAABAAA9QEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABImS4CAAAAAAQAAADgAwJEAAAAAAT0f+AE9H/gBPR/4AT0f+C+IWcoBPR/4AP0f+C9IWcoviFnKH4oaSi4BgIAviFnKAA7BgAxnQAAAMD/P8QPAABIvMABSLzAAQAAAAAAAAAA5gAAALgPAAAgAAAACAAAAAAAAAAeAAAAAQAAAAA7BgAAAAAAAAAGBgYGAADVarIGSLzAAb4hZygAAAAAAAAAAAT0f+AAAAAAAMD/PwAAAAAAAAAAAAAAANgBAAAAAAAAAAAAAAAAAAAAAAAA06nTqgAAAAAAAAAAAAAAAAAAAAALKhYFzV2v1AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAVWUBAAAAAABACIAAAAAAAAFAAAAAAAAAAAAAAAAAAAB/AAABAAAAAAAAAAAAAAAAfwAAAQAAAAAAAAAAAAAAAAAAAABsAAAAMmwVKe8SlJYBAAAAAAACAAE05yKR2vvJBgAAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADsOgYAAAAAAGDXMQABAAAABAQAAAAAAAAsPgIAAAAAAGDxEQAACAAAAAQAAPUBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAASJkuAgAAAAAEAAAA4AMCRAAAAAC+IWcoviFnKL4hZyi+IWcoBPR/4L4hZyi9IWcoA/R/4AT0f+AEL4bgADsGAAT0f+DABgIA+H0CAADA/z/YPwAASLzAAUe8wAEAAAAAvSFnKOYAAADMPwAAIAAAAAgAAAAAAAAAHgAAAAEAAADABgIAAAAAAAAABgYGBgAARzNooUi8wAEE9H/gAAAAAAAAAAC9IWcoAAAAAADA/z8AAAAAAAAAAAAAAAAYAAAAMwAAAFdlAQAAAAAA/xkFAAAAAAA=";

        let blob = data_encoding::BASE64
            .decode(CAPTURED_BLOB_B64.as_bytes())
            .expect("valid captured base64 pcblist64 blob");
        assert_eq!(blob.len(), 992);

        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert_eq!(
            parse_darwin_tcp_pcblist64_detailed(&blob, lo, 54186, lo, 54185),
            Ok(501)
        );
        assert_eq!(
            parse_darwin_tcp_pcblist64_detailed(&blob, lo, 54185, lo, 54186),
            Ok(501)
        );
        assert_eq!(
            parse_darwin_tcp_pcblist64_detailed(&blob, lo, 54187, lo, 54185),
            Err(DarwinPcbParseError::NotFound)
        );

        // 48-byte zero-record blob (24-byte header + 24-byte trailer) returned by macOS 27
        // when `sysctl -b net.inet.tcp.pcblist64` is invoked by a non-Apple binary.
        let zero_records = build_darwin_tcp_pcblist(&[]);
        assert_eq!(zero_records.len(), 48);
        let tcp_err = parse_darwin_tcp_pcblist64_detailed(&zero_records, lo, 54186, lo, 54185)
            .expect_err("zero-record table must fail closed");
        assert_eq!(tcp_err, DarwinPcbParseError::ZeroRecords);
        assert_eq!(
            tcp_err.to_string(),
            "kernel pcblist64 returned zero records"
        );
        assert!(tcp_err.to_string().contains("zero records"));

        let udp_err = parse_darwin_udp_pcblist64_detailed(&zero_records, lo, 54185, lo, 54186)
            .expect_err("zero-record UDP table must fail closed");
        assert_eq!(udp_err, DarwinPcbParseError::ZeroRecords);
        assert!(udp_err.to_string().contains("zero records"));

        // Malformed / short / ambiguous error variants also fail closed with distinct errors.
        assert_eq!(
            parse_darwin_tcp_pcblist64_detailed(&blob[..8], lo, 54186, lo, 54185),
            Err(DarwinPcbParseError::TooShort)
        );
        let mut bad_head = zero_records.clone();
        bad_head[0..4].copy_from_slice(&8u32.to_le_bytes());
        assert_eq!(
            parse_darwin_tcp_pcblist64_detailed(&bad_head, lo, 54186, lo, 54185),
            Err(DarwinPcbParseError::MalformedHeader)
        );
        assert_eq!(
            parse_darwin_tcp_pcblist64_detailed(&blob[..blob.len() - 4], lo, 54186, lo, 54185),
            Err(DarwinPcbParseError::Truncated)
        );
        assert_eq!(
            parse_darwin_tcp_pcblist64_detailed(
                &blob[..blob.len() - DARWIN_XINPGEN_MIN_LEN],
                lo,
                54186,
                lo,
                54185,
            ),
            Err(DarwinPcbParseError::MissingTerminator)
        );
        let dup_a = make_darwin_tcp_v4_record(
            Ipv4Addr::LOCALHOST,
            54186,
            Ipv4Addr::LOCALHOST,
            54185,
            DARWIN_TCPS_ESTABLISHED,
            501,
            0x1111,
        );
        let dup_b = make_darwin_tcp_v4_record(
            Ipv4Addr::LOCALHOST,
            54186,
            Ipv4Addr::LOCALHOST,
            54185,
            DARWIN_TCPS_ESTABLISHED,
            502,
            0x2222,
        );
        let ambig = build_darwin_tcp_pcblist(&[dup_a, dup_b]);
        assert_eq!(
            parse_darwin_tcp_pcblist64_detailed(&ambig, lo, 54186, lo, 54185),
            Err(DarwinPcbParseError::Ambiguous)
        );
    }

    #[test]
    fn darwin_udp_pcblist_keeps_all_uid_check_and_only_falls_back_on_zero_records() {
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let server_port = 7777;
        let peer_port = 5353;

        // 1. Non-empty pcblist64 with single same-UID match -> accepts without calling fallback.
        let own_rec = make_darwin_udp_v4_record(
            Ipv4Addr::UNSPECIFIED,
            peer_port,
            Ipv4Addr::UNSPECIFIED,
            0,
            501,
        );
        let single_buf = build_darwin_tcp_pcblist(std::slice::from_ref(&own_rec));
        verify_darwin_udp_pcblist_with_zero_records_fallback(
            &single_buf,
            501,
            lo,
            server_port,
            lo,
            peer_port,
            || panic!("libproc fallback must NOT run when pcblist64 returns records"),
        )
        .expect("single matching same-UID record in pcblist64 should accept");

        // 2. Non-empty pcblist64 with multi-UID SO_REUSEPORT -> rejects without calling fallback.
        let other_rec = make_darwin_udp_v4_record(
            Ipv4Addr::LOCALHOST,
            peer_port,
            Ipv4Addr::UNSPECIFIED,
            0,
            502,
        );
        let multi_uid_buf = build_darwin_tcp_pcblist(&[own_rec, other_rec]);
        let err = verify_darwin_udp_pcblist_with_zero_records_fallback(
            &multi_uid_buf,
            501,
            lo,
            server_port,
            lo,
            peer_port,
            || panic!("libproc fallback must NOT run on multi-UID pcblist64 mismatch"),
        )
        .unwrap_err();
        assert!(err.contains("502"), "unexpected error: {err}");

        // 3. Non-empty pcblist64 missing the peer -> rejects fail-closed without calling fallback.
        let unrelated_rec =
            make_darwin_udp_v4_record(Ipv4Addr::LOCALHOST, 40000, Ipv4Addr::UNSPECIFIED, 0, 501);
        let not_found_buf = build_darwin_tcp_pcblist(&[unrelated_rec]);
        let nf_err = verify_darwin_udp_pcblist_with_zero_records_fallback(
            &not_found_buf,
            501,
            lo,
            server_port,
            lo,
            peer_port,
            || panic!("libproc fallback must NOT run when non-empty pcblist64 omits peer"),
        )
        .unwrap_err();
        assert!(nf_err.contains("not found"), "unexpected error: {nf_err}");

        // 4. Truncated/malformed pcblist64 -> rejects fail-closed without calling fallback.
        let trunc_err = verify_darwin_udp_pcblist_with_zero_records_fallback(
            &[0u8; 8],
            501,
            lo,
            server_port,
            lo,
            peer_port,
            || panic!("libproc fallback must NOT run on malformed pcblist64"),
        )
        .unwrap_err();
        assert!(
            trunc_err.contains("failed parsing"),
            "unexpected error: {trunc_err}"
        );

        // 5. 48-byte zero-record pcblist64 (macOS 27 caller filtering) -> invokes fallback.
        let zero_buf = build_darwin_tcp_pcblist(&[]);
        let mut called = false;
        verify_darwin_udp_pcblist_with_zero_records_fallback(
            &zero_buf,
            501,
            lo,
            server_port,
            lo,
            peer_port,
            || {
                called = true;
                Ok(())
            },
        )
        .expect("ZeroRecords fallback Ok should accept");
        assert!(called, "libproc fallback must run on ZeroRecords");

        let fb_err = verify_darwin_udp_pcblist_with_zero_records_fallback(
            &zero_buf,
            501,
            lo,
            server_port,
            lo,
            peer_port,
            || Err("SO_REUSEPORT rejected".to_owned()),
        )
        .unwrap_err();
        assert!(
            fb_err.contains("SO_REUSEPORT"),
            "unexpected error: {fb_err}"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[tokio::test]
    async fn live_os_loopback_tcp_and_udp_same_uid_verification_succeeds() {
        // Live TCP loopback verification on the running OS kernel.
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind loopback tcp");
        let local_addr = listener.local_addr().unwrap();
        let client_fut = tokio::net::TcpStream::connect(local_addr);
        let accept_fut = listener.accept();
        let (client_res, accept_res) = tokio::join!(client_fut, accept_fut);
        let _client = client_res.expect("connect");
        let (_server_stream, peer_addr) = accept_res.expect("accept");

        verify_loopback_tcp_peer_uid_async(peer_addr, local_addr)
            .await
            .expect("live same-UID loopback TCP peer must pass");

        // Bogus non-existent peer port must fail closed.
        let bogus_peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
        assert!(
            verify_loopback_tcp_peer_uid_async(bogus_peer, local_addr)
                .await
                .is_err()
        );

        // Live UDP loopback verification on the running OS kernel.
        let udp_server = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind udp server");
        let udp_local = udp_server.local_addr().unwrap();
        let udp_client = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind udp client");
        udp_client.send_to(b"hello", udp_local).await.unwrap();
        let mut buf = [0u8; 32];
        let (_n, udp_peer) = udp_server.recv_from(&mut buf).await.unwrap();

        verify_loopback_udp_peer_uid_async(udp_local, udp_peer)
            .await
            .expect("live same-UID loopback UDP peer must pass");

        // Non-loopback peer rejected immediately.
        let remote_addr = SocketAddr::from(([192, 168, 1, 5], 50000));
        assert!(verify_loopback_udp_peer_uid(udp_local, remote_addr).is_err());
    }
}
