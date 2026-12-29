//! Minimal, audited macOS `libproc` FFI wrapper for fail-closed same-UID loopback
//! TCP and UDP peer verification.
//!
//! Why this crate exists:
//! - On macOS 27 (Darwin 27.2+), `net.inet.tcp.pcblist64` and `net.inet.udp.pcblist64`
//!   filter socket records by Apple platform binary status, so non-Apple binaries (and
//!   spawned `/usr/sbin/sysctl` helpers) see zero sockets for other same-UID processes.
//! - `libproc` (`proc_listpids`, `proc_pidinfo`, `proc_pidfdinfo`) remains accessible
//!   for same-UID processes and lets us verify socket ownership directly against XNU.
//! - Isolating the small `libproc` FFI surface here preserves `#![forbid(unsafe_code)]`
//!   across `hogman-cli` and all other workspace crates.
//! - On non-macOS targets, this crate compiles with zero `unsafe` code and zero platform
//!   dependencies.

#![deny(unsafe_code)]

use std::error::Error;
use std::fmt;
use std::time::Duration;

/// Default hard upper bound on PIDs inspected during one verification scan.
pub const DEFAULT_MAX_PIDS: usize = 4096;

/// Default hard upper bound on file descriptors inspected per same-UID PID.
pub const DEFAULT_MAX_FDS_PER_PID: usize = 4096;

/// Default wall-clock budget for one verification scan before failing closed.
pub const DEFAULT_SCAN_BUDGET: Duration = Duration::from_millis(50);

/// Bounds enforced on every `libproc` socket-ownership scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanLimits {
    /// Maximum number of PIDs inspected per call.
    pub max_pids: usize,
    /// Maximum number of file descriptors inspected per same-UID PID.
    pub max_fds_per_pid: usize,
    /// Maximum wall-clock time allowed for the scan before failing closed.
    pub budget: Duration,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_pids: DEFAULT_MAX_PIDS,
            max_fds_per_pid: DEFAULT_MAX_FDS_PER_PID,
            budget: DEFAULT_SCAN_BUDGET,
        }
    }
}

/// Fail-closed error returned when macOS `libproc` peer verification cannot prove
/// same-UID socket ownership.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupError {
    /// A required `libproc` syscall returned a negative error code.
    SyscallFailed(&'static str),
    /// `proc_listpids` returned zero processes.
    ZeroPids,
    /// The scan exhausted [`ScanLimits::budget`] before finding a matching socket.
    BudgetExceeded,
    /// A matching same-UID UDP socket has `SO_REUSEPORT` or `SO_REUSEADDR` enabled,
    /// which prevents proving single-UID ownership via same-UID `libproc` alone.
    SharedPortOptions,
    /// No same-UID process held a matching socket.
    NotFound,
}

impl fmt::Display for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SyscallFailed(call) => write!(f, "libproc syscall failed: {call}"),
            Self::ZeroPids => f.write_str("libproc returned zero PIDs"),
            Self::BudgetExceeded => f.write_str("libproc scan budget exceeded"),
            Self::SharedPortOptions => f.write_str(
                "matching same-UID UDP socket allows port reuse (SO_REUSEPORT/SO_REUSEADDR)",
            ),
            Self::NotFound => f.write_str("matching same-UID socket not found"),
        }
    }
}

impl Error for LookupError {}

#[cfg(target_os = "macos")]
mod darwin {
    use std::mem::{MaybeUninit, align_of, size_of};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr;
    use std::time::Instant;

    use super::{LookupError, ScanLimits};

    /// XNU `<sys/proc_info.h>` ABI constants and exact `#[repr(C)]` struct definitions
    /// for 64-bit macOS (`aarch64` / `x86_64`).
    #[allow(dead_code)]
    mod abi {
        use std::mem::{align_of, size_of};

        pub(super) const PROC_ALL_PIDS: u32 = 1;
        pub(super) const PROC_PIDFDSOCKETINFO: libc::c_int = 3;

        pub(super) const SOCKINFO_IN: libc::c_int = 1;
        pub(super) const SOCKINFO_TCP: libc::c_int = 2;

        pub(super) const TSI_S_ESTABLISHED: libc::c_int = 4;

        pub(super) const INI_IPV4: u8 = 0x1;
        pub(super) const INI_IPV6: u8 = 0x2;

        #[repr(C)]
        #[derive(Clone, Copy)]
        pub(super) struct ProcFileInfo {
            pub fi_openflags: u32,
            pub fi_status: u32,
            pub fi_offset: libc::off_t,
            pub fi_type: i32,
            pub fi_guardflags: u32,
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        pub(super) struct VinfoStat {
            pub vst_dev: u32,
            pub vst_mode: u16,
            pub vst_nlink: u16,
            pub vst_ino: u64,
            pub vst_uid: libc::uid_t,
            pub vst_gid: libc::gid_t,
            pub vst_atime: i64,
            pub vst_atimensec: i64,
            pub vst_mtime: i64,
            pub vst_mtimensec: i64,
            pub vst_ctime: i64,
            pub vst_ctimensec: i64,
            pub vst_birthtime: i64,
            pub vst_birthtimensec: i64,
            pub vst_size: libc::off_t,
            pub vst_blocks: i64,
            pub vst_blksize: i32,
            pub vst_flags: u32,
            pub vst_gen: u32,
            pub vst_rdev: u32,
            pub vst_qspare: [i64; 2],
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        pub(super) struct SockbufInfo {
            pub sbi_cc: u32,
            pub sbi_hiwat: u32,
            pub sbi_mbcnt: u32,
            pub sbi_mbmax: u32,
            pub sbi_lowat: u32,
            pub sbi_flags: i16,
            pub sbi_timeo: i16,
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        pub(super) struct In4In6Addr {
            pub i46a_pad32: [u32; 3],
            pub i46a_addr4: [u8; 4],
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        pub(super) union InAddr {
            pub ina_46: In4In6Addr,
            pub ina_6: [u8; 16],
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        pub(super) struct InSockInfoV4 {
            pub in4_tos: libc::c_uchar,
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        pub(super) struct InSockInfoV6 {
            pub in6_hlim: u8,
            pub in6_cksum: libc::c_int,
            pub in6_ifindex: libc::c_ushort,
            pub in6_hops: libc::c_short,
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        pub(super) struct InSockInfo {
            pub insi_fport: libc::c_int,
            pub insi_lport: libc::c_int,
            pub insi_gencnt: u64,
            pub insi_flags: u32,
            pub insi_flow: u32,
            pub insi_vflag: u8,
            pub insi_ip_ttl: u8,
            pub rfu_1: u32,
            pub insi_faddr: InAddr,
            pub insi_laddr: InAddr,
            pub insi_v4: InSockInfoV4,
            pub insi_v6: InSockInfoV6,
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        pub(super) struct TcpSockInfo {
            pub tcpsi_ini: InSockInfo,
            pub tcpsi_state: libc::c_int,
            pub tcpsi_timer: [libc::c_int; 4],
            pub tcpsi_mss: libc::c_int,
            pub tcpsi_flags: u32,
            pub rfu_1: u32,
            pub tcpsi_tp: u64,
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        pub(super) union SocketProto {
            pub pri_in: InSockInfo,
            pub pri_tcp: TcpSockInfo,
            /// Matches `struct un_sockinfo`, the largest member of `socket_info::soi_proto`
            /// (`2 * u64 + 2 * [u8; SOCK_MAXADDRLEN(255)] + 2 bytes tail padding = 528 bytes`,
            /// 8-byte aligned).
            pub pri_un_pad: [u64; 66],
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        pub(super) struct SocketInfo {
            pub soi_stat: VinfoStat,
            pub soi_so: u64,
            pub soi_pcb: u64,
            pub soi_type: libc::c_int,
            pub soi_protocol: libc::c_int,
            pub soi_family: libc::c_int,
            pub soi_options: libc::c_short,
            pub soi_linger: libc::c_short,
            pub soi_state: libc::c_short,
            pub soi_qlen: libc::c_short,
            pub soi_incqlen: libc::c_short,
            pub soi_qlimit: libc::c_short,
            pub soi_timeo: libc::c_short,
            pub soi_error: libc::c_ushort,
            pub soi_oobmark: u32,
            pub soi_rcv: SockbufInfo,
            pub soi_snd: SockbufInfo,
            pub soi_kind: libc::c_int,
            pub rfu_1: u32,
            pub soi_proto: SocketProto,
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        pub(super) struct SocketFdInfo {
            pub pfi: ProcFileInfo,
            pub psi: SocketInfo,
        }

        // Compile-time layout assertions verified against macOS SDK `<sys/proc_info.h>`.
        const _: () = assert!(size_of::<ProcFileInfo>() == 24 && align_of::<ProcFileInfo>() == 8);
        const _: () = assert!(size_of::<VinfoStat>() == 136 && align_of::<VinfoStat>() == 8);
        const _: () = assert!(size_of::<SockbufInfo>() == 24 && align_of::<SockbufInfo>() == 4);
        const _: () = assert!(size_of::<In4In6Addr>() == 16 && align_of::<In4In6Addr>() == 4);
        const _: () = assert!(size_of::<InAddr>() == 16 && align_of::<InAddr>() == 4);
        const _: () = assert!(size_of::<InSockInfo>() == 80 && align_of::<InSockInfo>() == 8);
        const _: () = assert!(size_of::<TcpSockInfo>() == 120 && align_of::<TcpSockInfo>() == 8);
        const _: () = assert!(size_of::<SocketProto>() == 528 && align_of::<SocketProto>() == 8);
        const _: () = assert!(size_of::<SocketInfo>() == 768 && align_of::<SocketInfo>() == 8);
        const _: () = assert!(size_of::<SocketFdInfo>() == 792 && align_of::<SocketFdInfo>() == 8);
    }

    #[derive(Debug, Clone, Copy)]
    struct InetSocketSnapshot {
        kind: libc::c_int,
        family: libc::c_int,
        sock_type: libc::c_int,
        protocol: libc::c_int,
        options: libc::c_short,
        tcp_state: Option<libc::c_int>,
        vflag: u8,
        local_port: u16,
        foreign_port: u16,
        local_v4: Ipv4Addr,
        foreign_v4: Ipv4Addr,
        local_v6: Ipv6Addr,
        foreign_v6: Ipv6Addr,
    }

    fn decode_xnu_port(raw: libc::c_int) -> u16 {
        // XNU stores network-byte-order u16 in the low 16 bits of `insi_lport` / `insi_fport`.
        u16::from_be((raw as u32 & 0xffff) as u16)
    }

    fn unmap_ip(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V4(v4) => IpAddr::V4(v4),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
        }
    }

    /// Returns the current process's effective Unix UID via `geteuid(2)`.
    #[allow(unsafe_code)]
    pub fn effective_uid() -> u32 {
        // SAFETY: `libc::geteuid` takes no pointers, never fails, and returns `uid_t` (`u32`).
        unsafe { libc::geteuid() }
    }

    #[allow(unsafe_code)]
    fn list_all_pids(max_pids: usize) -> Result<Vec<libc::pid_t>, LookupError> {
        const MAX_C_INT_PIDS: usize = (libc::c_int::MAX as usize) / size_of::<libc::pid_t>();

        // SAFETY: Passing a null buffer and size `0` is the documented `libproc` sizing query;
        // XNU does not dereference the null pointer and returns the byte estimate or `<= 0`.
        let raw_bytes = unsafe { libc::proc_listpids(abi::PROC_ALL_PIDS, 0, ptr::null_mut(), 0) };
        if raw_bytes < 0 {
            return Err(LookupError::SyscallFailed("proc_listpids"));
        }
        if raw_bytes == 0 {
            return Err(LookupError::ZeroPids);
        }

        let est_pids = (raw_bytes as usize) / size_of::<libc::pid_t>();
        let cap_pids = est_pids
            .saturating_add(64)
            .min(max_pids)
            .min(MAX_C_INT_PIDS);
        if cap_pids == 0 {
            return Ok(Vec::new());
        }

        let mut pids: Vec<libc::pid_t> = vec![0; cap_pids];
        let buf_bytes = (pids.len() * size_of::<libc::pid_t>()) as libc::c_int;

        // SAFETY: `pids.as_mut_ptr()` points to `buf_bytes` initialized writable bytes aligned
        // to `align_of::<libc::pid_t>()`.
        let written = unsafe {
            libc::proc_listpids(
                abi::PROC_ALL_PIDS,
                0,
                pids.as_mut_ptr().cast::<libc::c_void>(),
                buf_bytes,
            )
        };
        if written < 0 {
            return Err(LookupError::SyscallFailed("proc_listpids"));
        }

        let count = ((written as usize) / size_of::<libc::pid_t>()).min(pids.len());
        pids.truncate(count);
        if pids.is_empty() {
            return Err(LookupError::ZeroPids);
        }
        Ok(pids)
    }

    #[allow(unsafe_code)]
    fn pid_effective_uid(pid: libc::pid_t) -> Option<u32> {
        let mut info = MaybeUninit::<libc::proc_bsdinfo>::zeroed();
        let expected = size_of::<libc::proc_bsdinfo>() as libc::c_int;

        // SAFETY: `info.as_mut_ptr()` points to `expected` writable bytes with
        // `align_of::<libc::proc_bsdinfo>()`.
        let ret = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast::<libc::c_void>(),
                expected,
            )
        };
        if ret < expected {
            return None;
        }

        // SAFETY: `info` was zero-initialized and XNU wrote at least `size_of::<proc_bsdinfo>()`
        // bytes; every field of `libc::proc_bsdinfo` is a plain integer/byte valid for all bit patterns.
        let info = unsafe { info.assume_init() };
        Some(info.pbi_uid)
    }

    #[allow(unsafe_code)]
    fn list_pid_fds(pid: libc::pid_t, max_fds: usize, buf: &mut Vec<libc::proc_fdinfo>) -> usize {
        const MAX_C_INT_FDS: usize = (libc::c_int::MAX as usize) / size_of::<libc::proc_fdinfo>();

        if max_fds == 0 {
            return 0;
        }

        // SAFETY: Null buffer + size `0` is the documented `PROC_PIDLISTFDS` sizing query.
        let raw_bytes =
            unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, ptr::null_mut(), 0) };
        if raw_bytes <= 0 {
            return 0;
        }

        let est_fds = (raw_bytes as usize) / size_of::<libc::proc_fdinfo>();
        let cap_fds = est_fds.saturating_add(16).min(max_fds).min(MAX_C_INT_FDS);
        if cap_fds == 0 {
            return 0;
        }

        buf.clear();
        buf.resize(
            cap_fds,
            libc::proc_fdinfo {
                proc_fd: 0,
                proc_fdtype: 0,
            },
        );
        let buf_bytes = (buf.len() * size_of::<libc::proc_fdinfo>()) as libc::c_int;

        // SAFETY: `buf.as_mut_ptr()` points to `buf_bytes` initialized writable bytes aligned
        // to `align_of::<libc::proc_fdinfo>()`.
        let written = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDLISTFDS,
                0,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf_bytes,
            )
        };
        if written <= 0 {
            return 0;
        }

        ((written as usize) / size_of::<libc::proc_fdinfo>()).min(buf.len())
    }

    #[allow(unsafe_code)]
    fn read_pid_fd_socket(pid: libc::pid_t, fd: libc::c_int) -> Option<InetSocketSnapshot> {
        const EXPECTED_LEN: libc::c_int = size_of::<abi::SocketFdInfo>() as libc::c_int;
        let _ = align_of::<abi::SocketFdInfo>();

        let mut raw = MaybeUninit::<abi::SocketFdInfo>::zeroed();

        // SAFETY: `raw.as_mut_ptr()` points to `EXPECTED_LEN` (792) writable bytes aligned to
        // `align_of::<abi::SocketFdInfo>()` (8), matching XNU's `struct socket_fdinfo`.
        let ret = unsafe {
            libc::proc_pidfdinfo(
                pid,
                fd,
                abi::PROC_PIDFDSOCKETINFO,
                raw.as_mut_ptr().cast::<libc::c_void>(),
                EXPECTED_LEN,
            )
        };
        if ret != EXPECTED_LEN {
            return None;
        }

        // SAFETY: `raw` was zero-initialized and XNU reported writing exact `sizeof(socket_fdinfo)`
        // bytes; every field we read is a POD integer or byte array valid for all bit patterns.
        let info = unsafe { raw.assume_init() };
        let psi = &info.psi;

        let (in_info, tcp_state) = match psi.soi_kind {
            abi::SOCKINFO_TCP => {
                // SAFETY: `soi_kind == SOCKINFO_TCP` selects the `pri_tcp` member of `soi_proto`.
                let tcp = unsafe { &psi.soi_proto.pri_tcp };
                (&tcp.tcpsi_ini, Some(tcp.tcpsi_state))
            }
            abi::SOCKINFO_IN => {
                // SAFETY: `soi_kind == SOCKINFO_IN` selects the `pri_in` member of `soi_proto`.
                let inet = unsafe { &psi.soi_proto.pri_in };
                (inet, None)
            }
            _ => return None,
        };

        // SAFETY: `InAddr` is a `#[repr(C)]` union of two 16-byte POD views (`In4In6Addr` and
        // `[u8; 16]`) initialized by zeroing and overwritten by the kernel.
        let (local_v4, foreign_v4, local_v6, foreign_v6) = unsafe {
            (
                Ipv4Addr::from(in_info.insi_laddr.ina_46.i46a_addr4),
                Ipv4Addr::from(in_info.insi_faddr.ina_46.i46a_addr4),
                Ipv6Addr::from(in_info.insi_laddr.ina_6),
                Ipv6Addr::from(in_info.insi_faddr.ina_6),
            )
        };

        Some(InetSocketSnapshot {
            kind: psi.soi_kind,
            family: psi.soi_family,
            sock_type: psi.soi_type,
            protocol: psi.soi_protocol,
            options: psi.soi_options,
            tcp_state,
            vflag: in_info.insi_vflag,
            local_port: decode_xnu_port(in_info.insi_lport),
            foreign_port: decode_xnu_port(in_info.insi_fport),
            local_v4,
            foreign_v4,
            local_v6,
            foreign_v6,
        })
    }

    fn extract_inet_addrs(sock: &InetSocketSnapshot, want_v4: bool) -> Option<(IpAddr, IpAddr)> {
        if want_v4 {
            if (sock.vflag & abi::INI_IPV4) != 0 {
                return Some((IpAddr::V4(sock.local_v4), IpAddr::V4(sock.foreign_v4)));
            }
            if (sock.vflag & abi::INI_IPV6) != 0 {
                return Some((
                    unmap_ip(IpAddr::V6(sock.local_v6)),
                    unmap_ip(IpAddr::V6(sock.foreign_v6)),
                ));
            }
            None
        } else if (sock.vflag & abi::INI_IPV6) != 0 {
            Some((
                unmap_ip(IpAddr::V6(sock.local_v6)),
                unmap_ip(IpAddr::V6(sock.foreign_v6)),
            ))
        } else {
            None
        }
    }

    fn deadline_exceeded(deadline: Option<Instant>) -> bool {
        deadline.is_some_and(|d| Instant::now() >= d)
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ScanAction {
        /// Socket did not match; continue scanning.
        Continue,
        /// Socket matched conclusively; accept immediately.
        AcceptNow,
        /// Socket matched cleanly, but keep scanning remaining same-UID sockets to rule out
        /// any conflicting shared-port socket.
        RecordMatchAndContinue,
        /// Matching socket violated a fail-closed safety invariant; reject immediately.
        RejectNow(LookupError),
    }

    fn scan_same_uid_sockets<F>(
        expected_uid: u32,
        limits: ScanLimits,
        matcher: F,
    ) -> Result<(), LookupError>
    where
        F: Fn(&InetSocketSnapshot) -> ScanAction,
    {
        let start = Instant::now();
        if limits.budget.is_zero() {
            return Err(LookupError::BudgetExceeded);
        }
        let deadline = start.checked_add(limits.budget);

        if limits.max_pids == 0 || limits.max_fds_per_pid == 0 {
            return Err(LookupError::NotFound);
        }

        let pids = list_all_pids(limits.max_pids)?;
        if deadline_exceeded(deadline) {
            return Err(LookupError::BudgetExceeded);
        }

        let self_pid = std::process::id() as libc::pid_t;
        let mut fd_buf: Vec<libc::proc_fdinfo> = Vec::new();
        let mut inspected_pids = 0usize;
        let mut saw_safe_match = false;

        let mut check_pid = |pid: libc::pid_t| -> Result<bool, LookupError> {
            if deadline_exceeded(deadline) {
                return Err(LookupError::BudgetExceeded);
            }
            let Some(pid_uid) = pid_effective_uid(pid) else {
                return Ok(false);
            };
            if pid_uid != expected_uid {
                return Ok(false);
            }

            let fd_count = list_pid_fds(pid, limits.max_fds_per_pid, &mut fd_buf);
            for (idx, fd) in fd_buf[..fd_count].iter().enumerate() {
                if (idx & 63) == 0 && deadline_exceeded(deadline) {
                    return Err(LookupError::BudgetExceeded);
                }
                if fd.proc_fdtype != libc::PROX_FDTYPE_SOCKET as u32 {
                    continue;
                }
                if let Some(sock) = read_pid_fd_socket(pid, fd.proc_fd) {
                    match matcher(&sock) {
                        ScanAction::Continue => {}
                        ScanAction::AcceptNow => return Ok(true),
                        ScanAction::RecordMatchAndContinue => {
                            saw_safe_match = true;
                        }
                        ScanAction::RejectNow(err) => return Err(err),
                    }
                }
            }
            Ok(false)
        };

        // Check our own process first (still verifying `pbi_uid == expected_uid`) so
        // same-process loopback traffic resolves immediately without scanning other PIDs.
        if self_pid > 0 {
            inspected_pids += 1;
            if check_pid(self_pid)? {
                return Ok(());
            }
        }

        for pid in pids {
            if inspected_pids >= limits.max_pids {
                break;
            }
            if pid <= 0 || pid == self_pid {
                continue;
            }
            inspected_pids += 1;
            if check_pid(pid)? {
                return Ok(());
            }
        }

        if saw_safe_match {
            Ok(())
        } else {
            Err(LookupError::NotFound)
        }
    }

    /// Verifies via bounded `libproc` inspection that a process owned by `expected_uid`
    /// currently holds an `ESTABLISHED` TCP socket matching the exact client 4-tuple
    /// `(local == peer_ip:peer_port, remote == server_ip:server_port)`.
    ///
    /// Strictly fails closed on any syscall error, zero PIDs, scan budget exhaustion,
    /// mismatched UID, or missing socket.
    pub fn verify_same_uid_tcp_peer(
        expected_uid: u32,
        peer_ip: IpAddr,
        peer_port: u16,
        server_ip: IpAddr,
        server_port: u16,
        limits: ScanLimits,
    ) -> Result<(), LookupError> {
        let peer_ip = unmap_ip(peer_ip);
        let server_ip = unmap_ip(server_ip);
        if peer_port == 0
            || server_port == 0
            || peer_ip.is_ipv4() != server_ip.is_ipv4()
            || (peer_ip == server_ip && peer_port == server_port)
        {
            return Err(LookupError::NotFound);
        }

        let want_v4 = peer_ip.is_ipv4();
        scan_same_uid_sockets(expected_uid, limits, |sock| {
            if sock.kind != abi::SOCKINFO_TCP
                || sock.tcp_state != Some(abi::TSI_S_ESTABLISHED)
                || (sock.family != libc::AF_INET && sock.family != libc::AF_INET6)
                || sock.local_port != peer_port
                || sock.foreign_port != server_port
            {
                return ScanAction::Continue;
            }
            let Some((loc_ip, rem_ip)) = extract_inet_addrs(sock, want_v4) else {
                return ScanAction::Continue;
            };
            if loc_ip == peer_ip && rem_ip == server_ip {
                ScanAction::AcceptNow
            } else {
                ScanAction::Continue
            }
        })
    }

    /// Verifies via bounded `libproc` inspection that a process owned by `expected_uid`
    /// currently holds a UDP socket bound to `peer_port` (on `peer_ip` or wildcard) that
    /// is either unconnected (`foreign == 0`) or connected to `(server_ip, server_port)`,
    /// and that NO matching same-UID socket enables `SO_REUSEPORT` (`0x0200`) or
    /// `SO_REUSEADDR` (`0x0004`).
    ///
    /// Without `SO_REUSEPORT` or `SO_REUSEADDR`, XNU refuses a second unicast bind on the
    /// same port by another user, so an exclusive same-UID match proves single-UID ownership
    /// even when `libproc` cannot inspect other users' processes.
    ///
    /// Strictly fails closed on any syscall error, zero PIDs, scan budget exhaustion,
    /// shared-port socket options, mismatched UID, or missing socket.
    pub fn verify_same_uid_udp_peer(
        expected_uid: u32,
        server_ip: IpAddr,
        server_port: u16,
        peer_ip: IpAddr,
        peer_port: u16,
        limits: ScanLimits,
    ) -> Result<(), LookupError> {
        const FORBIDDEN_UDP_REUSE_OPTIONS: libc::c_int = libc::SO_REUSEADDR | libc::SO_REUSEPORT;

        let server_ip = unmap_ip(server_ip);
        let peer_ip = unmap_ip(peer_ip);
        if server_port == 0
            || peer_port == 0
            || server_ip.is_ipv4() != peer_ip.is_ipv4()
            || (server_ip == peer_ip && server_port == peer_port)
        {
            return Err(LookupError::NotFound);
        }

        let want_v4 = peer_ip.is_ipv4();
        scan_same_uid_sockets(expected_uid, limits, |sock| {
            if sock.kind != abi::SOCKINFO_IN
                || sock.sock_type != libc::SOCK_DGRAM
                || sock.protocol != libc::IPPROTO_UDP
                || (sock.family != libc::AF_INET && sock.family != libc::AF_INET6)
                || sock.local_port != peer_port
            {
                return ScanAction::Continue;
            }
            let Some((loc_ip, rem_ip)) = extract_inet_addrs(sock, want_v4) else {
                return ScanAction::Continue;
            };
            if loc_ip.is_ipv4() != want_v4 {
                return ScanAction::Continue;
            }
            if loc_ip != peer_ip && !loc_ip.is_unspecified() {
                return ScanAction::Continue;
            }
            let endpoint_matches = if sock.foreign_port == 0 {
                rem_ip.is_unspecified() && rem_ip.is_ipv4() == want_v4
            } else {
                sock.foreign_port == server_port && rem_ip == server_ip
            };
            if !endpoint_matches {
                return ScanAction::Continue;
            }
            if (libc::c_int::from(sock.options) & FORBIDDEN_UDP_REUSE_OPTIONS) != 0 {
                return ScanAction::RejectNow(LookupError::SharedPortOptions);
            }
            ScanAction::RecordMatchAndContinue
        })
    }

    /// Stamps macOS Gatekeeper `com.apple.quarantine` (`"0081;<8-hex-unix-ts>;Hogman;"`)
    /// directly onto an already-open regular file or directory file descriptor via
    /// `libc::fsetxattr` (zero path TOCTOU).
    ///
    /// Fails closed returning `Err(io::Error::last_os_error())` if `fsetxattr` fails.
    #[allow(unsafe_code)]
    pub fn stamp_quarantine_fd(
        fd: std::os::fd::BorrowedFd<'_>,
        timestamp_secs: u64,
    ) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;

        let val = format!("0081;{timestamp_secs:08x};Hogman;");
        let bytes = val.as_bytes();
        // SAFETY:
        // - `fd` is a valid borrowed file descriptor for the duration of this call.
        // - `c"com.apple.quarantine".as_ptr()` is a static NUL-terminated C string.
        // - `bytes.as_ptr()` is valid for reads of `bytes.len()` bytes.
        // - `position = 0` and `options = 0` are valid for `com.apple.quarantine` on regular
        //   files and directories.
        let rc = unsafe {
            libc::fsetxattr(
                fd.as_raw_fd(),
                c"com.apple.quarantine".as_ptr(),
                bytes.as_ptr().cast::<libc::c_void>(),
                bytes.len(),
                0,
                0,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use std::io::Write;
        use std::mem::{align_of, offset_of, size_of};
        use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
        use std::os::fd::AsRawFd;
        use std::process::{Command, Stdio};
        use std::sync::Mutex;
        use std::time::Duration;

        use super::*;

        // Serialize live socket tests so parallel child spawns (`python3`) cannot inherit a
        // newly opened socket FD during macOS's non-atomic `socket()`/`accept()` -> `FD_CLOEXEC`
        // window and keep a dropped test socket alive across assertions.
        static LIVE_SOCKET_TEST_LOCK: Mutex<()> = Mutex::new(());

        #[allow(unsafe_code)]
        fn set_udp_socket_option(sock: &UdpSocket, optname: libc::c_int) {
            let val: libc::c_int = 1;
            // SAFETY: `sock.as_raw_fd()` is a live owned socket FD and `&val` points to a
            // valid `c_int` of length `size_of::<libc::c_int>()`.
            let rc = unsafe {
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    optname,
                    (&raw const val).cast::<libc::c_void>(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            assert_eq!(rc, 0, "setsockopt({optname}) failed");
        }

        #[test]
        fn abi_layout_matches_macos_sdk_proc_info_h() {
            assert_eq!(size_of::<abi::ProcFileInfo>(), 24);
            assert_eq!(align_of::<abi::ProcFileInfo>(), 8);
            assert_eq!(size_of::<abi::VinfoStat>(), 136);
            assert_eq!(align_of::<abi::VinfoStat>(), 8);
            assert_eq!(size_of::<abi::SockbufInfo>(), 24);
            assert_eq!(align_of::<abi::SockbufInfo>(), 4);
            assert_eq!(size_of::<abi::In4In6Addr>(), 16);
            assert_eq!(offset_of!(abi::In4In6Addr, i46a_pad32), 0);
            assert_eq!(offset_of!(abi::In4In6Addr, i46a_addr4), 12);

            assert_eq!(size_of::<abi::InSockInfo>(), 80);
            assert_eq!(align_of::<abi::InSockInfo>(), 8);
            assert_eq!(offset_of!(abi::InSockInfo, insi_fport), 0);
            assert_eq!(offset_of!(abi::InSockInfo, insi_lport), 4);
            assert_eq!(offset_of!(abi::InSockInfo, insi_gencnt), 8);
            assert_eq!(offset_of!(abi::InSockInfo, insi_flags), 16);
            assert_eq!(offset_of!(abi::InSockInfo, insi_flow), 20);
            assert_eq!(offset_of!(abi::InSockInfo, insi_vflag), 24);
            assert_eq!(offset_of!(abi::InSockInfo, insi_ip_ttl), 25);
            assert_eq!(offset_of!(abi::InSockInfo, rfu_1), 28);
            assert_eq!(offset_of!(abi::InSockInfo, insi_faddr), 32);
            assert_eq!(offset_of!(abi::InSockInfo, insi_laddr), 48);
            assert_eq!(offset_of!(abi::InSockInfo, insi_v4), 64);
            assert_eq!(offset_of!(abi::InSockInfo, insi_v6), 68);

            assert_eq!(size_of::<abi::TcpSockInfo>(), 120);
            assert_eq!(align_of::<abi::TcpSockInfo>(), 8);
            assert_eq!(offset_of!(abi::TcpSockInfo, tcpsi_ini), 0);
            assert_eq!(offset_of!(abi::TcpSockInfo, tcpsi_state), 80);
            assert_eq!(offset_of!(abi::TcpSockInfo, tcpsi_timer), 84);
            assert_eq!(offset_of!(abi::TcpSockInfo, tcpsi_mss), 100);
            assert_eq!(offset_of!(abi::TcpSockInfo, tcpsi_flags), 104);
            assert_eq!(offset_of!(abi::TcpSockInfo, rfu_1), 108);
            assert_eq!(offset_of!(abi::TcpSockInfo, tcpsi_tp), 112);

            assert_eq!(size_of::<abi::SocketInfo>(), 768);
            assert_eq!(align_of::<abi::SocketInfo>(), 8);
            assert_eq!(offset_of!(abi::SocketInfo, soi_stat), 0);
            assert_eq!(offset_of!(abi::SocketInfo, soi_so), 136);
            assert_eq!(offset_of!(abi::SocketInfo, soi_pcb), 144);
            assert_eq!(offset_of!(abi::SocketInfo, soi_type), 152);
            assert_eq!(offset_of!(abi::SocketInfo, soi_protocol), 156);
            assert_eq!(offset_of!(abi::SocketInfo, soi_family), 160);
            assert_eq!(offset_of!(abi::SocketInfo, soi_options), 164);
            assert_eq!(offset_of!(abi::SocketInfo, soi_rcv), 184);
            assert_eq!(offset_of!(abi::SocketInfo, soi_snd), 208);
            assert_eq!(offset_of!(abi::SocketInfo, soi_kind), 232);
            assert_eq!(offset_of!(abi::SocketInfo, rfu_1), 236);
            assert_eq!(offset_of!(abi::SocketInfo, soi_proto), 240);

            assert_eq!(size_of::<abi::SocketFdInfo>(), 792);
            assert_eq!(align_of::<abi::SocketFdInfo>(), 8);
            assert_eq!(offset_of!(abi::SocketFdInfo, pfi), 0);
            assert_eq!(offset_of!(abi::SocketFdInfo, psi), 24);
        }

        #[test]
        fn live_same_process_tcp_ipv4_and_ipv6_verify_and_fail_closed() {
            let _serial = LIVE_SOCKET_TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let my_uid = effective_uid();

            // IPv4 loopback pair
            let listener4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind v4");
            let server4 = listener4.local_addr().unwrap();
            let client4 = TcpStream::connect(server4).expect("connect v4");
            let (_accepted4, peer4) = listener4.accept().expect("accept v4");

            assert_eq!(
                verify_same_uid_tcp_peer(
                    my_uid,
                    peer4.ip(),
                    peer4.port(),
                    server4.ip(),
                    server4.port(),
                    ScanLimits::default(),
                ),
                Ok(())
            );
            // Wrong port fails closed.
            assert_eq!(
                verify_same_uid_tcp_peer(
                    my_uid,
                    peer4.ip(),
                    peer4.port().wrapping_add(1).max(1),
                    server4.ip(),
                    server4.port(),
                    ScanLimits::default(),
                ),
                Err(LookupError::NotFound)
            );
            // Wrong UID fails closed.
            assert_eq!(
                verify_same_uid_tcp_peer(
                    my_uid.wrapping_add(1),
                    peer4.ip(),
                    peer4.port(),
                    server4.ip(),
                    server4.port(),
                    ScanLimits::default(),
                ),
                Err(LookupError::NotFound)
            );
            // Zero scan budget fails closed deterministically.
            assert_eq!(
                verify_same_uid_tcp_peer(
                    my_uid,
                    peer4.ip(),
                    peer4.port(),
                    server4.ip(),
                    server4.port(),
                    ScanLimits {
                        budget: Duration::ZERO,
                        ..ScanLimits::default()
                    },
                ),
                Err(LookupError::BudgetExceeded)
            );

            // Closed client socket fails closed.
            drop(client4);
            assert_eq!(
                verify_same_uid_tcp_peer(
                    my_uid,
                    peer4.ip(),
                    peer4.port(),
                    server4.ip(),
                    server4.port(),
                    ScanLimits::default(),
                ),
                Err(LookupError::NotFound)
            );

            // IPv6 loopback pair
            let listener6 = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).expect("bind v6");
            let server6 = listener6.local_addr().unwrap();
            let client6 = TcpStream::connect(server6).expect("connect v6");
            let (_accepted6, peer6) = listener6.accept().expect("accept v6");

            assert_eq!(
                verify_same_uid_tcp_peer(
                    my_uid,
                    peer6.ip(),
                    peer6.port(),
                    server6.ip(),
                    server6.port(),
                    ScanLimits::default(),
                ),
                Ok(())
            );
            drop(client6);
            assert_eq!(
                verify_same_uid_tcp_peer(
                    my_uid,
                    peer6.ip(),
                    peer6.port(),
                    server6.ip(),
                    server6.port(),
                    ScanLimits::default(),
                ),
                Err(LookupError::NotFound)
            );
        }

        #[test]
        fn live_cross_process_tcp_loopback_accepts_open_and_rejects_after_exit() {
            let _serial = LIVE_SOCKET_TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let my_uid = effective_uid();
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind listener");
            let server = listener.local_addr().unwrap();

            let script = format!(
                "import socket, sys; s = socket.create_connection(('127.0.0.1', {})); sys.stdin.read(1); s.close()",
                server.port()
            );
            let mut child = Command::new("/usr/bin/python3")
                .args(["-c", &script])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn python3 tcp peer");

            let (_stream, peer) = listener.accept().expect("accept child tcp peer");
            assert_eq!(
                verify_same_uid_tcp_peer(
                    my_uid,
                    peer.ip(),
                    peer.port(),
                    server.ip(),
                    server.port(),
                    ScanLimits::default(),
                ),
                Ok(())
            );
            assert_eq!(
                verify_same_uid_tcp_peer(
                    my_uid.wrapping_add(1),
                    peer.ip(),
                    peer.port(),
                    server.ip(),
                    server.port(),
                    ScanLimits::default(),
                ),
                Err(LookupError::NotFound)
            );

            // Signal child to close socket and exit cleanly.
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(b"q");
            }
            let status = child.wait().expect("wait child");
            assert!(status.success(), "python3 tcp helper failed: {status}");

            assert_eq!(
                verify_same_uid_tcp_peer(
                    my_uid,
                    peer.ip(),
                    peer.port(),
                    server.ip(),
                    server.port(),
                    ScanLimits::default(),
                ),
                Err(LookupError::NotFound)
            );
        }

        #[test]
        fn live_same_process_and_cross_process_udp_loopback_verify_and_fail_closed() {
            let _serial = LIVE_SOCKET_TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let my_uid = effective_uid();

            // 1. Same-process unconnected UDP socket.
            let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind udp server");
            server
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let server_addr = server.local_addr().unwrap();

            let unconn = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind udp unconn");
            unconn.send_to(b"hi", server_addr).expect("send unconn");
            let mut buf = [0u8; 16];
            let (_, unconn_peer) = server.recv_from(&mut buf).expect("recv unconn");

            assert_eq!(
                verify_same_uid_udp_peer(
                    my_uid,
                    server_addr.ip(),
                    server_addr.port(),
                    unconn_peer.ip(),
                    unconn_peer.port(),
                    ScanLimits::default(),
                ),
                Ok(())
            );
            assert_eq!(
                verify_same_uid_udp_peer(
                    my_uid.wrapping_add(1),
                    server_addr.ip(),
                    server_addr.port(),
                    unconn_peer.ip(),
                    unconn_peer.port(),
                    ScanLimits::default(),
                ),
                Err(LookupError::NotFound)
            );
            assert_eq!(
                verify_same_uid_udp_peer(
                    my_uid,
                    server_addr.ip(),
                    server_addr.port(),
                    unconn_peer.ip(),
                    unconn_peer.port(),
                    ScanLimits {
                        budget: Duration::ZERO,
                        ..ScanLimits::default()
                    },
                ),
                Err(LookupError::BudgetExceeded)
            );
            drop(unconn);
            assert_eq!(
                verify_same_uid_udp_peer(
                    my_uid,
                    server_addr.ip(),
                    server_addr.port(),
                    unconn_peer.ip(),
                    unconn_peer.port(),
                    ScanLimits::default(),
                ),
                Err(LookupError::NotFound)
            );

            // 2. Same-process connected UDP socket (accepts matching server, rejects wrong server port).
            let conn = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind udp conn");
            conn.connect(server_addr).expect("connect udp");
            conn.send(b"hi").expect("send conn");
            let (_, conn_peer) = server.recv_from(&mut buf).expect("recv conn");

            assert_eq!(
                verify_same_uid_udp_peer(
                    my_uid,
                    server_addr.ip(),
                    server_addr.port(),
                    conn_peer.ip(),
                    conn_peer.port(),
                    ScanLimits::default(),
                ),
                Ok(())
            );
            assert_eq!(
                verify_same_uid_udp_peer(
                    my_uid,
                    server_addr.ip(),
                    server_addr.port().wrapping_add(1).max(1),
                    conn_peer.ip(),
                    conn_peer.port(),
                    ScanLimits::default(),
                ),
                Err(LookupError::NotFound)
            );
            drop(conn);

            // 3. Cross-process UDP socket (unconnected + connected) held open by child process.
            for connected in [false, true] {
                let script = if connected {
                    format!(
                        "import socket, sys; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(('127.0.0.1', {})); s.send(b'ok'); sys.stdin.read(1); s.close()",
                        server_addr.port()
                    )
                } else {
                    format!(
                        "import socket, sys; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b'ok', ('127.0.0.1', {})); sys.stdin.read(1); s.close()",
                        server_addr.port()
                    )
                };
                let mut child = Command::new("/usr/bin/python3")
                    .args(["-c", &script])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .spawn()
                    .expect("spawn python3 udp peer");

                let (_, child_peer): (usize, SocketAddr) =
                    server.recv_from(&mut buf).expect("recv child udp");
                assert_eq!(
                    verify_same_uid_udp_peer(
                        my_uid,
                        server_addr.ip(),
                        server_addr.port(),
                        child_peer.ip(),
                        child_peer.port(),
                        ScanLimits::default(),
                    ),
                    Ok(()),
                    "cross-process UDP (connected={connected}) must verify while child is alive"
                );
                assert_eq!(
                    verify_same_uid_udp_peer(
                        my_uid.wrapping_add(1),
                        server_addr.ip(),
                        server_addr.port(),
                        child_peer.ip(),
                        child_peer.port(),
                        ScanLimits::default(),
                    ),
                    Err(LookupError::NotFound)
                );

                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(b"q");
                }
                let status = child.wait().expect("wait udp child");
                assert!(status.success(), "python3 udp helper failed: {status}");

                assert_eq!(
                    verify_same_uid_udp_peer(
                        my_uid,
                        server_addr.ip(),
                        server_addr.port(),
                        child_peer.ip(),
                        child_peer.port(),
                        ScanLimits::default(),
                    ),
                    Err(LookupError::NotFound),
                    "cross-process UDP (connected={connected}) must reject after child exits"
                );
            }
        }

        #[test]
        fn live_udp_rejects_reuseport_and_reuseaddr_and_accepts_exclusive_wildcard() {
            let _serial = LIVE_SOCKET_TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let my_uid = effective_uid();

            let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind udp server");
            server
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let server_addr = server.local_addr().unwrap();
            let mut buf = [0u8; 16];

            // Exclusive wildcard socket (no SO_REUSEPORT / SO_REUSEADDR) -> accepted.
            let exclusive_wild = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("bind wild");
            exclusive_wild
                .send_to(b"ok", server_addr)
                .expect("send wild");
            let (_, wild_peer) = server.recv_from(&mut buf).expect("recv wild");
            assert_eq!(
                verify_same_uid_udp_peer(
                    my_uid,
                    server_addr.ip(),
                    server_addr.port(),
                    wild_peer.ip(),
                    wild_peer.port(),
                    ScanLimits::default(),
                ),
                Ok(())
            );
            drop(exclusive_wild);

            // Wildcard socket with SO_REUSEPORT -> MUST be rejected fail-closed.
            let reuseport_wild =
                UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("bind reuseport wild");
            set_udp_socket_option(&reuseport_wild, libc::SO_REUSEPORT);
            reuseport_wild
                .send_to(b"rp", server_addr)
                .expect("send reuseport wild");
            let (_, rp_peer) = server.recv_from(&mut buf).expect("recv reuseport wild");
            assert_eq!(
                verify_same_uid_udp_peer(
                    my_uid,
                    server_addr.ip(),
                    server_addr.port(),
                    rp_peer.ip(),
                    rp_peer.port(),
                    ScanLimits::default(),
                ),
                Err(LookupError::SharedPortOptions)
            );
            drop(reuseport_wild);

            // Wildcard socket with SO_REUSEADDR -> MUST be rejected fail-closed.
            let reuseaddr_wild =
                UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("bind reuseaddr wild");
            set_udp_socket_option(&reuseaddr_wild, libc::SO_REUSEADDR);
            reuseaddr_wild
                .send_to(b"ra", server_addr)
                .expect("send reuseaddr wild");
            let (_, ra_peer) = server.recv_from(&mut buf).expect("recv reuseaddr wild");
            assert_eq!(
                verify_same_uid_udp_peer(
                    my_uid,
                    server_addr.ip(),
                    server_addr.port(),
                    ra_peer.ip(),
                    ra_peer.port(),
                    ScanLimits::default(),
                ),
                Err(LookupError::SharedPortOptions)
            );
            drop(reuseaddr_wild);
        }

        #[allow(unsafe_code)]
        fn read_quarantine_xattr_fd(fd: std::os::fd::BorrowedFd<'_>) -> std::io::Result<String> {
            let mut buf = [0u8; 256];
            // SAFETY: `fd` is a live borrowed FD, `c"com.apple.quarantine"` is NUL-terminated,
            // and `buf` is writable for `buf.len()` bytes.
            let n = unsafe {
                libc::fgetxattr(
                    fd.as_raw_fd(),
                    c"com.apple.quarantine".as_ptr(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    0,
                    0,
                )
            };
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let raw = &buf[..n as usize];
            Ok(String::from_utf8(raw.to_vec()).expect("quarantine xattr must be UTF-8"))
        }

        #[test]
        fn stamp_quarantine_fd_sets_exact_xattr_on_regular_file_and_directory_fd() {
            use std::os::fd::AsFd;
            use std::os::unix::fs::OpenOptionsExt;

            let unique = format!(
                "hogman-darwin-proc-quarantine-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let tmp_dir = std::env::temp_dir().join(unique);
            std::fs::create_dir(&tmp_dir).expect("create temp dir");

            let ts: u64 = 0x6789_abcd;
            let expected = format!("0081;{ts:08x};Hogman;");

            // 1. Regular file FD
            let file_path = tmp_dir.join("payload.bin");
            let file = std::fs::OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .open(&file_path)
                .expect("create temp file");
            stamp_quarantine_fd(file.as_fd(), ts).expect("stamp_quarantine_fd on file");
            let got_file = read_quarantine_xattr_fd(file.as_fd()).expect("fgetxattr on file");
            assert_eq!(got_file, expected);

            // 2. Directory FD (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW`)
            let folder_path = tmp_dir.join("received-folder");
            std::fs::create_dir(&folder_path).expect("create received folder");
            let dir_fd = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(&folder_path)
                .expect("open directory fd");
            stamp_quarantine_fd(dir_fd.as_fd(), ts).expect("stamp_quarantine_fd on dir");
            let got_dir = read_quarantine_xattr_fd(dir_fd.as_fd()).expect("fgetxattr on dir");
            assert_eq!(got_dir, expected);

            let _ = std::fs::remove_dir_all(&tmp_dir);
        }
    }
}

#[cfg(target_os = "macos")]
pub use darwin::{
    effective_uid, stamp_quarantine_fd, verify_same_uid_tcp_peer, verify_same_uid_udp_peer,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_limits_defaults_and_error_display_are_explicit() {
        let limits = ScanLimits::default();
        assert_eq!(limits.max_pids, DEFAULT_MAX_PIDS);
        assert_eq!(limits.max_fds_per_pid, DEFAULT_MAX_FDS_PER_PID);
        assert_eq!(limits.budget, DEFAULT_SCAN_BUDGET);

        assert!(
            LookupError::SyscallFailed("proc_listpids")
                .to_string()
                .contains("proc_listpids")
        );
        assert!(LookupError::ZeroPids.to_string().contains("zero PIDs"));
        assert!(LookupError::BudgetExceeded.to_string().contains("budget"));
        assert!(
            LookupError::SharedPortOptions
                .to_string()
                .contains("SO_REUSEPORT")
        );
        assert!(LookupError::NotFound.to_string().contains("not found"));
    }
}
