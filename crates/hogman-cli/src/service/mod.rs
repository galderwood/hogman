//! Pure V2 per-user background service management (`hogman service`) with zero `sudo`
//! and strict `#4401` binary ownership/permission enforcement.
//!
//! Supported user-space service managers:
//! - macOS: `launchd` LaunchAgent (`~/Library/LaunchAgents/network.hogman.{daemon,hostd}.plist`,
//!   mode `0600`, `O_NOFOLLOW`)
//! - Linux: `systemd --user` (`~/.config/systemd/user/hogman-{daemon,hostd}.service`,
//!   mode `0644`, `O_NOFOLLOW`, `UMask=0077`, `NoNewPrivileges=yes`, `PrivateTmp=yes`,
//!   with quiet skip when user systemd is unavailable)
//! - Windows: per-user Scheduled Task (`\HogmanDaemon`, `\HogmanHostd`, `ONLOGON`, zero UAC,
//!   direct `schtasks.exe` argv arrays — never `cmd /c`)

pub mod launchd;
pub mod systemd;
pub mod windows;
pub mod windows_acl;

#[cfg(test)]
mod tests;

pub(crate) use windows_acl::verify_windows_staging_dir_acl;
pub use windows_acl::{
    WINDOWS_FORBIDDEN_WRITE_MASK, WINDOWS_TRUSTED_INSTALLER_SID, strip_windows_verbatim_prefix,
    strip_windows_verbatim_prefix_str, verify_windows_sddl_security,
};

use std::collections::HashSet;
use std::io::{self, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use hogman_dag::GroupId;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Error returned whenever a caller attempts to install, start, or restart the retired
/// per-user `ServiceKind::Hostd` service (unified into `hogman daemon`).
pub const UNIFIED_HOSTD_SERVICE_ERROR: &str = "per-user `hogman-hostd` has been unified into `hogman daemon`; run `hogman service install` (for dedicated sealed servers, use `hogman hostd serve --config <path>`)";

/// Managed Hogman V2 per-user background service kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceKind {
    /// Unified desktop client and embedded hosting daemon (`hogman daemon`).
    Daemon,
    /// Legacy per-user host daemon unit (status, stop, uninstall, and retirement only).
    Hostd,
}

impl ServiceKind {
    /// Short CLI/service identifier (`hogman-daemon`/`hogman-hostd` in prod;
    /// `hogman-dev-daemon`/`hogman-dev-hostd` under `--features dev-client`).
    pub const fn service_name(self) -> &'static str {
        #[cfg(not(feature = "dev-client"))]
        {
            match self {
                Self::Daemon => "hogman-daemon",
                Self::Hostd => "hogman-hostd",
            }
        }
        #[cfg(feature = "dev-client")]
        {
            match self {
                Self::Daemon => "hogman-dev-daemon",
                Self::Hostd => "hogman-dev-hostd",
            }
        }
    }

    /// Human-readable description embedded in service descriptors.
    pub const fn description(self) -> &'static str {
        #[cfg(not(feature = "dev-client"))]
        {
            match self {
                Self::Daemon => "Hogman V2 background client daemon",
                Self::Hostd => "Hogman V2 host share daemon",
            }
        }
        #[cfg(feature = "dev-client")]
        {
            match self {
                Self::Daemon => "Hogman V2 dev-client background daemon (non-prod)",
                Self::Hostd => "Hogman V2 dev-client host share daemon (non-prod)",
            }
        }
    }

    /// Foreground fallback command shown when no per-user service manager is active.
    pub const fn foreground_command(self) -> &'static str {
        #[cfg(not(feature = "dev-client"))]
        {
            match self {
                Self::Daemon => "hogman daemon",
                Self::Hostd => "hogman hostd serve",
            }
        }
        #[cfg(feature = "dev-client")]
        {
            match self {
                Self::Daemon => "hogman-dev daemon",
                Self::Hostd => "hogman-dev hostd serve",
            }
        }
    }
}

/// Target per-user service manager platform (injectable for cross-platform tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServicePlatform {
    Launchd,
    Systemd,
    Windows,
}

impl ServicePlatform {
    /// Returns the service manager platform for the current OS.
    pub const fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::Launchd
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Self::Systemd
        }
    }

    /// Lowercase platform name for structured status output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Launchd => "launchd",
            Self::Systemd => "systemd",
            Self::Windows => "windows",
        }
    }
}

/// Captured output of a subprocess invoked via argv arrays (never a shell).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdOutput {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Default maximum wall-clock wait for macOS `launchctl bootout` async process exit (`5s`).
pub const DEFAULT_LAUNCHD_BOOTOUT_WAIT: Duration = Duration::from_secs(5);

/// Default poll interval while confirming macOS `launchctl bootout` exit (`200ms`).
pub const DEFAULT_LAUNCHD_BOOTOUT_POLL_INTERVAL: Duration = Duration::from_millis(200);

/// Injectable command executor so unit tests exercise every platform manager without
/// invoking live `launchctl`, `systemctl`, `schtasks.exe`, or `reg.exe`.
pub trait CommandRunner: Send + Sync {
    fn run(&self, program: &str, args: &[String]) -> io::Result<CmdOutput>;

    /// Maximum wait and poll interval after `launchctl bootout` while confirming legacy
    /// `network.hogman.hostd` has exited (`5s` at `200ms` in production).
    fn bootout_poll_budget(&self) -> (Duration, Duration) {
        (
            DEFAULT_LAUNCHD_BOOTOUT_WAIT,
            DEFAULT_LAUNCHD_BOOTOUT_POLL_INTERVAL,
        )
    }
}

/// Default hard wall-clock deadline for service-manager subprocesses (`launchctl`, `systemctl`,
/// `schtasks.exe`, `reg.exe`).
pub const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum stdout or stderr bytes permitted from a single service-manager subprocess (D-56:
/// exceeding this limit fails closed with an error instead of silently truncating output).
const MAX_COMMAND_OUTPUT_BYTES: usize = 1024 * 1024;

/// Formats a timeout duration cleanly for user-facing diagnostics (e.g. `30s`, `150ms`).
pub(crate) fn format_timeout_duration(timeout: Duration) -> String {
    if timeout.as_secs() > 0 && timeout.subsec_millis() == 0 {
        format!("{}s", timeout.as_secs())
    } else {
        format!("{}ms", timeout.as_millis())
    }
}

#[derive(Debug, PartialEq, Eq)]
struct PipeDrainResult {
    bytes: Vec<u8>,
    overflowed: bool,
    total_bytes: u64,
}

fn drain_pipe_with_limit<R: io::Read>(mut reader: R, limit: usize) -> PipeDrainResult {
    let mut captured = Vec::new();
    let mut total_bytes = 0u64;
    let mut overflowed = false;
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total_bytes = total_bytes.saturating_add(n as u64);
                if !overflowed {
                    if captured.len().saturating_add(n) > limit {
                        overflowed = true;
                        // Clear partial buffer and keep draining to EOF so the child never
                        // deadlocks on a full pipe; caller returns an explicit D-56 error.
                        captured.clear();
                    } else {
                        captured.extend_from_slice(&buf[..n]);
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    PipeDrainResult {
        bytes: captured,
        overflowed,
        total_bytes,
    }
}

fn drain_pipe<R: io::Read>(reader: R) -> PipeDrainResult {
    drain_pipe_with_limit(reader, MAX_COMMAND_OUTPUT_BYTES)
}

fn recv_pipe_bounded(
    rx: Option<std::sync::mpsc::Receiver<PipeDrainResult>>,
    deadline: Instant,
    program: &str,
    stream_name: &str,
    timeout: Duration,
) -> io::Result<PipeDrainResult> {
    let Some(rx) = rx else {
        return Ok(PipeDrainResult {
            bytes: Vec::new(),
            overflowed: false,
            total_bytes: 0,
        });
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    match rx.recv_timeout(remaining) {
        Ok(res) => Ok(res),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "command `{program}` {stream_name} pipe remained open past {} deadline",
                format_timeout_duration(timeout)
            ),
        )),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::other(format!(
            "command `{program}` {stream_name} reader exited unexpectedly"
        ))),
    }
}

/// Default production command runner invoking `std::process::Command` strictly with argv arrays
/// and enforcing a hard wall-clock timeout (default [`DEFAULT_COMMAND_TIMEOUT`]).
#[derive(Debug, Clone, Copy)]
pub struct SystemCommandRunner {
    timeout: Duration,
}

impl Default for SystemCommandRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemCommandRunner {
    /// Creates a [`SystemCommandRunner`] with the default [`DEFAULT_COMMAND_TIMEOUT`] (`30s`).
    pub const fn new() -> Self {
        Self {
            timeout: DEFAULT_COMMAND_TIMEOUT,
        }
    }

    /// Creates a [`SystemCommandRunner`] with an explicit per-command wall-clock timeout.
    pub const fn with_timeout(timeout: Duration) -> Self {
        Self { timeout }
    }

    /// Returns the configured per-command wall-clock timeout.
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }
}

/// Executes a pre-configured `std::process::Command` with `Stdio::null()` stdin, bounded
/// stdout/stderr pipe drains (`MAX_COMMAND_OUTPUT_BYTES`), and a hard wall-clock `timeout`
/// (killing and reaping the child process if it exceeds `timeout`).
pub(crate) fn run_std_command_bounded(
    cmd: &mut std::process::Command,
    timeout: Duration,
) -> io::Result<CmdOutput> {
    let program = cmd.get_program().to_string_lossy().into_owned();
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout_rx = child.stdout.take().map(|out| {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let _ = tx.send(drain_pipe(out));
        });
        rx
    });
    let stderr_rx = child.stderr.take().map(|err| {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let _ = tx.send(drain_pipe(err));
        });
        rx
    });

    let deadline = Instant::now() + timeout;
    let mut poll_sleep = Duration::from_millis(5);
    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!(
                            "command `{program}` timed out after {}",
                            format_timeout_duration(timeout)
                        ),
                    ));
                }
                let remaining = deadline.saturating_duration_since(now);
                std::thread::sleep(poll_sleep.min(remaining));
                poll_sleep = (poll_sleep * 2).min(Duration::from_millis(25));
            }
        }
    };

    let stdout_res = recv_pipe_bounded(stdout_rx, deadline, &program, "stdout", timeout)?;
    let stderr_res = recv_pipe_bounded(stderr_rx, deadline, &program, "stderr", timeout)?;
    if stdout_res.overflowed || stderr_res.overflowed {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "command `{program}` output exceeded {MAX_COMMAND_OUTPUT_BYTES} byte limit (stdout={} bytes, stderr={} bytes)",
                stdout_res.total_bytes, stderr_res.total_bytes
            ),
        ));
    }

    Ok(CmdOutput {
        success: status.success(),
        exit_code: status.code(),
        stdout: String::from_utf8_lossy(&stdout_res.bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_res.bytes).into_owned(),
    })
}

impl CommandRunner for SystemCommandRunner {
    fn run(&self, program: &str, args: &[String]) -> io::Result<CmdOutput> {
        let mut cmd = std::process::Command::new(program);
        cmd.args(args);
        run_std_command_bounded(&mut cmd, self.timeout)
    }
}

/// Injectable filesystem/environment configuration for per-user service management.
///
/// Tests construct a [`ServiceEnv`] backed by a temporary directory so real user directories
/// (`~/Library/LaunchAgents`, `~/.config/systemd/user`) are never modified.
#[derive(Debug, Clone)]
pub struct ServiceEnv {
    pub platform: ServicePlatform,
    pub home_dir: Option<PathBuf>,
    pub xdg_config_home: Option<PathBuf>,
    pub xdg_runtime_dir: Option<PathBuf>,
    pub state_dir: PathBuf,
    /// Optional explicit directory overriding `~/Library/LaunchAgents` or `~/.config/systemd/user`.
    pub service_dir_override: Option<PathBuf>,
    /// Current effective Unix UID (`None` on Windows).
    pub uid: Option<u32>,
}

impl ServiceEnv {
    /// Builds a [`ServiceEnv`] from the current OS environment.
    pub fn from_system(state_dir: PathBuf) -> Self {
        let home_dir = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let xdg_config_home = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let xdg_runtime_dir = std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        #[cfg(unix)]
        let uid = crate::peer_uid::current_uid().ok();
        #[cfg(not(unix))]
        let uid = None;

        Self {
            platform: ServicePlatform::current(),
            home_dir,
            xdg_config_home,
            xdg_runtime_dir,
            state_dir,
            service_dir_override: None,
            uid,
        }
    }

    /// Returns the effective Unix UID from `self.uid` or `crate::peer_uid::current_uid()`.
    pub fn effective_uid(&self) -> anyhow::Result<u32> {
        if let Some(uid) = self.uid {
            return Ok(uid);
        }
        #[cfg(unix)]
        {
            crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))
        }
        #[cfg(not(unix))]
        {
            bail!("Unix UID is unavailable on this platform")
        }
    }
}

/// Request parameters for installing a per-user background service.
#[derive(Debug, Clone)]
pub struct ServiceInstallRequest {
    pub kind: ServiceKind,
    pub binary_path: PathBuf,
}

/// Structured outcome returned by [`install_service`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ServiceInstallOutcome {
    Installed {
        kind: ServiceKind,
        platform: ServicePlatform,
        label: String,
        unit_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wants_symlink_path: Option<String>,
        binary_path: String,
        started: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    Skipped {
        kind: ServiceKind,
        platform: ServicePlatform,
        reason: String,
        hint: String,
    },
}

/// Structured status returned by [`service_status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub kind: ServiceKind,
    pub platform: ServicePlatform,
    pub label: String,
    pub unit_path: String,
    pub installed: bool,
    pub running: bool,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub detail: String,
}

/// Structured outcome returned by [`uninstall_service`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceUninstallOutcome {
    pub kind: ServiceKind,
    pub platform: ServicePlatform,
    pub label: String,
    pub unit_path: String,
    pub removed: bool,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Rejects NUL or any ASCII control characters (`\r`, `\n`, `< 0x20`, `0x7f`) in interpolated strings.
pub(crate) fn validate_no_control_chars(label: &str, value: &str) -> anyhow::Result<()> {
    if value.is_empty() {
        bail!("{label} must not be empty");
    }
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        bail!("{label} must not contain NUL or ASCII control characters");
    }
    Ok(())
}

/// Rejects NUL or ASCII control characters in a UTF-8 path and returns its string form.
pub(crate) fn path_to_safe_utf8<'a>(label: &str, path: &'a Path) -> anyhow::Result<&'a str> {
    let s = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("{label} path must be valid UTF-8"))?;
    validate_no_control_chars(label, s)?;
    Ok(s)
}

/// Resolves an arbitrary path to a clean absolute path without requiring the final component
/// to exist yet (canonicalizing the deepest existing ancestor).
pub(crate) fn resolve_clean_absolute_path(path: &Path) -> anyhow::Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    let mut existing = normalized.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        if let Some(name) = existing.file_name() {
            tail.push(name.to_os_string());
        } else {
            break;
        }
        match existing.parent() {
            Some(p) if !p.as_os_str().is_empty() && p != existing => existing = p,
            _ => break,
        }
    }
    if let Ok(mut canon) = std::fs::canonicalize(existing) {
        for seg in tail.into_iter().rev() {
            canon.push(seg);
        }
        return Ok(strip_windows_verbatim_prefix(&canon));
    }
    Ok(strip_windows_verbatim_prefix(&normalized))
}

/// Enforces `#4401` binary security invariants on Unix and Windows before writing a service
/// descriptor or Native Messaging launcher:
/// - Must be an **absolute** path with no NUL or ASCII control characters.
/// - Canonicalizes symlinks and verifies the canonical target is a **regular file**.
/// - On Unix (`#![forbid(unsafe_code)]`):
///   - Owned by `current_uid()` (or UID `0` for system-wide root-installed binaries).
///   - Executable and NOT setuid/setgid (`(mode & 0o6000) == 0`).
///   - NOT group- or world-writable (`(mode & 0o022) == 0`).
///   - Immediate parent directory is neither group- nor world-writable (`(mode & 0o022) == 0`),
///     and no ancestor directory is group- or world-writable unless root-owned and sticky
///     (`duid == 0 && (mode & 0o1000) != 0`).
/// - On Windows:
///   - Strips `\\?\` verbatim prefix and verifies owner SID + DACL (rejecting untrusted owners,
///     null/empty DACLs, and non-read-only Allow ACEs for Everyone, Authenticated Users, Users, or
///     foreign SIDs) on the binary and every non-root ancestor directory.
pub fn verify_executable_binary(raw_path: &Path) -> anyhow::Result<PathBuf> {
    #[cfg(unix)]
    {
        let my_uid = crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
        verify_executable_binary_for_uid(raw_path, my_uid)
    }
    #[cfg(not(unix))]
    {
        verify_executable_binary_non_unix(raw_path)
    }
}

#[cfg(unix)]
pub(crate) fn verify_executable_binary_for_uid(
    raw_path: &Path,
    expected_uid: u32,
) -> anyhow::Result<PathBuf> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let raw_str = path_to_safe_utf8("binary", raw_path)?;
    if !raw_path.is_absolute() {
        bail!(
            "refusing non-absolute binary path '{raw_str}': service and native-host binaries must use an absolute path"
        );
    }

    // Check raw_path's immediate parent directory too before following any symlink (B5).
    if let Some(raw_parent) = raw_path.parent().filter(|p| !p.as_os_str().is_empty())
        && let Ok(pmeta) = std::fs::metadata(raw_parent)
    {
        let pmode = pmeta.permissions().mode() & 0o7777;
        if (pmode & 0o022) != 0 {
            bail!(
                "refusing binary '{}': parent directory '{}' is group- or world-writable (mode {:04o})",
                raw_path.display(),
                raw_parent.display(),
                pmode
            );
        }
    }

    let canon = std::fs::canonicalize(raw_path)
        .with_context(|| format!("cannot resolve binary path '{}'", raw_path.display()))?;
    let _ = path_to_safe_utf8("canonical binary", &canon)?;
    if !canon.is_absolute() {
        bail!(
            "canonical binary path '{}' is not absolute",
            canon.display()
        );
    }

    // Reject symlinks/non-regular files prior to opening (prevents hanging on FIFOs/devices).
    let lmeta = std::fs::symlink_metadata(&canon)
        .with_context(|| format!("cannot stat binary '{}'", canon.display()))?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        bail!(
            "refusing binary '{}': must be a regular file",
            canon.display()
        );
    }

    // Open with O_NOFOLLOW | O_NONBLOCK and inspect fstat metadata to defeat path-swap TOCTOU.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock())
        .open(&canon)
        .with_context(|| {
            format!(
                "failed opening binary '{}' with O_NOFOLLOW",
                canon.display()
            )
        })?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        bail!(
            "refusing binary '{}': must be a regular file",
            canon.display()
        );
    }

    let uid = meta.uid();
    if uid != expected_uid && uid != 0 {
        bail!(
            "refusing binary '{}' owned by UID {uid} (must be owned by current UID {expected_uid} or root)",
            canon.display()
        );
    }

    let mode = meta.permissions().mode() & 0o7777;
    if (mode & 0o6000) != 0 {
        bail!(
            "refusing setuid/setgid binary '{}' (mode {:04o})",
            canon.display(),
            mode
        );
    }
    if (mode & 0o022) != 0 {
        bail!(
            "refusing group- or world-writable binary '{}' (mode {:04o}); chmod go-w first",
            canon.display(),
            mode
        );
    }
    let executable = if uid == expected_uid {
        (mode & 0o100) != 0
    } else {
        (mode & 0o111) != 0
    };
    if !executable {
        bail!(
            "refusing non-executable binary '{}' (mode {:04o})",
            canon.display(),
            mode
        );
    }

    // Verify immediate parent and every ancestor directory up to '/'.
    let mut is_immediate_parent = true;
    let mut cur = canon.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        let dmeta = std::fs::symlink_metadata(dir).with_context(|| {
            format!(
                "cannot stat ancestor directory '{}' for binary '{}'",
                dir.display(),
                canon.display()
            )
        })?;
        let dmode = dmeta.permissions().mode() & 0o7777;
        verify_ancestor_dir_policy(
            &canon,
            dir,
            is_immediate_parent,
            dmeta.file_type().is_dir(),
            dmeta.file_type().is_symlink(),
            dmeta.uid(),
            dmode,
            expected_uid,
        )?;
        is_immediate_parent = false;
        cur = dir.parent();
    }

    Ok(canon)
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_ancestor_dir_policy(
    canon: &Path,
    dir: &Path,
    is_immediate_parent: bool,
    is_dir: bool,
    is_symlink: bool,
    duid: u32,
    dmode: u32,
    expected_uid: u32,
) -> anyhow::Result<()> {
    let label = if is_immediate_parent {
        "parent"
    } else {
        "ancestor"
    };
    if is_symlink || !is_dir {
        bail!(
            "refusing binary '{}': {label} directory '{}' must be a real directory (not a symlink)",
            canon.display(),
            dir.display()
        );
    }
    if duid != expected_uid && duid != 0 {
        bail!(
            "refusing binary '{}': {label} directory '{}' is owned by UID {duid} (expected {expected_uid} or root)",
            canon.display(),
            dir.display()
        );
    }
    if is_immediate_parent {
        if (dmode & 0o022) != 0 {
            bail!(
                "refusing binary '{}': parent directory '{}' is group- or world-writable (mode {:04o})",
                canon.display(),
                dir.display(),
                dmode
            );
        }
    } else if (dmode & 0o022) != 0 && !(duid == 0 && (dmode & 0o1000) != 0) {
        bail!(
            "refusing binary '{}': ancestor directory '{}' is group- or world-writable without root-owned sticky bit (mode {:04o}, uid {duid})",
            canon.display(),
            dir.display(),
            dmode
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_executable_binary_non_unix(raw_path: &Path) -> anyhow::Result<PathBuf> {
    let raw_str = path_to_safe_utf8("binary", raw_path)?;
    if !raw_path.is_absolute() {
        bail!(
            "refusing non-absolute binary path '{raw_str}': service and native-host binaries must use an absolute path"
        );
    }
    let canon = strip_windows_verbatim_prefix(
        &std::fs::canonicalize(raw_path)
            .with_context(|| format!("cannot resolve binary path '{}'", raw_path.display()))?,
    );
    let _ = path_to_safe_utf8("canonical binary", &canon)?;
    let meta = std::fs::metadata(&canon)?;
    if !meta.is_file() {
        bail!(
            "refusing binary '{}': must be a regular file",
            canon.display()
        );
    }
    #[cfg(windows)]
    windows_acl::verify_windows_path_and_ancestors_acl(&canon, true)?;
    Ok(canon)
}

/// Creates missing components of `dir` without loosening permissions on pre-existing directories,
/// refusing symlinks or non-directories along created segments.
pub(crate) fn create_dir_all_with_mode(dir: &Path, create_mode: u32) -> anyhow::Result<()> {
    if dir == Path::new(".") || dir == Path::new("/") {
        return Ok(());
    }
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                bail!("directory path '{}' must not contain '..'", dir.display());
            }
            Component::Normal(seg) => {
                cur.push(seg);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if !meta.file_type().is_symlink() && !meta.is_dir() {
                            bail!("ancestor '{}' is not a directory", cur.display());
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        match std::fs::create_dir(&cur) {
                            Ok(()) => {
                                #[cfg(unix)]
                                {
                                    use std::os::unix::fs::PermissionsExt;
                                    std::fs::set_permissions(
                                        &cur,
                                        std::fs::Permissions::from_mode(create_mode),
                                    )?;
                                }
                                #[cfg(not(unix))]
                                let _ = create_mode;
                            }
                            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                                let meta = std::fs::symlink_metadata(&cur)?;
                                if meta.file_type().is_symlink() || !meta.is_dir() {
                                    bail!("ancestor '{}' is not a real directory", cur.display());
                                }
                            }
                            Err(e) => return Err(e.into()),
                        }
                    }
                    Err(err) => return Err(err.into()),
                }
            }
        }
    }
    Ok(())
}

/// Atomically writes `bytes` to `target` with `O_NOFOLLOW`, owner verification, regular-file
/// verification, explicit mode enforcement, CSPRNG temp staging, and parent directory `fsync`.
pub(crate) fn atomic_write_verified_file(
    target: &Path,
    bytes: &[u8],
    file_mode: u32,
    create_dir_mode: u32,
) -> anyhow::Result<()> {
    let base_name = target.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        anyhow::anyhow!(
            "refusing to write '{}': path must end in a valid UTF-8 filename",
            target.display()
        )
    })?;
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "refusing to write '{}': missing parent directory",
                target.display()
            )
        })?;

    create_dir_all_with_mode(parent, create_dir_mode)?;

    let parent_meta = std::fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        bail!(
            "refusing to write '{}': parent '{}' is a symlink or not a directory",
            target.display(),
            parent.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let expected_uid = crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
        if parent_meta.uid() != expected_uid {
            bail!(
                "refusing to write '{}': parent directory '{}' is owned by UID {} (expected {expected_uid})",
                target.display(),
                parent.display(),
                parent_meta.uid()
            );
        }
    }

    verify_existing_regular_target(target)?;

    let mut rand_suffix = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rand_suffix)
        .map_err(|_| anyhow::anyhow!("OS CSPRNG failed generating temp filename suffix"))?;
    let tmp_path = parent.join(format!(".{base_name}.tmp-{}", hex::encode(rand_suffix)));
    rand_suffix.zeroize();

    let res: anyhow::Result<()> = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(file_mode)
                .custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock());
        }
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(file_mode))?;
        }
        #[cfg(not(unix))]
        let _ = file_mode;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);

        // Re-verify existing target right before atomic rename.
        verify_existing_regular_target(target)?;
        std::fs::rename(&tmp_path, target)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut dir_opts = std::fs::OpenOptions::new();
            dir_opts
                .read(true)
                .custom_flags(crate::state::unix_o_nofollow());
            if let Ok(dir_file) = dir_opts.open(parent) {
                let _ = dir_file.sync_all();
            }
        }
        Ok(())
    })();

    if let Err(err) = res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

fn verify_existing_regular_target(target: &Path) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("refusing to overwrite symlink '{}'", target.display());
            }
            if !meta.file_type().is_file() {
                bail!(
                    "refusing to overwrite non-regular file '{}'",
                    target.display()
                );
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
                let expected_uid =
                    crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
                if meta.uid() != expected_uid {
                    bail!(
                        "refusing to overwrite '{}' owned by UID {} (expected {expected_uid})",
                        target.display(),
                        meta.uid()
                    );
                }
                let f = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock())
                    .open(target)
                    .with_context(|| {
                        format!(
                            "refusing to overwrite '{}' (O_NOFOLLOW check failed)",
                            target.display()
                        )
                    })?;
                let fmeta = f.metadata()?;
                if !fmeta.file_type().is_file() || fmeta.uid() != expected_uid {
                    bail!(
                        "refusing to overwrite '{}': target changed during verification",
                        target.display()
                    );
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

/// Legacy standalone host daemon executable filename retired during single-binary cutover.
pub const LEGACY_HOSTD_BINARY_NAME: &str = if cfg!(windows) {
    "hogman-hostd.exe"
} else {
    "hogman-hostd"
};

/// Safely removes a stale regular-file same-UID sibling `hogman-hostd` / `hogman-hostd.exe`
/// binary next to `hogman_binary`, strictly enforcing `O_NOFOLLOW | O_NONBLOCK` on Unix and
/// rejecting symlinks, reparse points, directories, and foreign-owned files.
///
/// Returns `Ok(Some(removed_path))` when a stale binary was removed, `Ok(None)` when absent.
/// Callers MUST invoke this strictly AFTER confirming legacy per-user `ServiceKind::Hostd`
/// has stopped (`S6`, `#5413`).
pub fn remove_stale_sibling_hostd_binary(hogman_binary: &Path) -> anyhow::Result<Option<PathBuf>> {
    // Under `dev-client`, never remove a user's side-by-side prod `hogman-hostd` binary.
    #[cfg(feature = "dev-client")]
    {
        let _ = hogman_binary;
        Ok(None)
    }

    #[cfg(not(feature = "dev-client"))]
    {
    let Some(parent) = hogman_binary.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(None);
    };
    let parent_meta = std::fs::symlink_metadata(parent).with_context(|| {
        format!(
            "cannot inspect install directory '{}' before removing legacy {LEGACY_HOSTD_BINARY_NAME}",
            parent.display()
        )
    })?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        bail!(
            "refusing to remove legacy {LEGACY_HOSTD_BINARY_NAME}: install directory '{}' is a symlink or not a directory",
            parent.display()
        );
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (parent_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            bail!(
                "refusing to remove legacy {LEGACY_HOSTD_BINARY_NAME}: install directory '{}' is a reparse point",
                parent.display()
            );
        }
    }

    let candidate = parent.join(LEGACY_HOSTD_BINARY_NAME);
    if candidate == hogman_binary {
        return Ok(None);
    }

    let lmeta = match std::fs::symlink_metadata(&candidate) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed inspecting stale legacy binary '{}'",
                    candidate.display()
                )
            });
        }
    };
    if lmeta.file_type().is_symlink() {
        bail!(
            "refusing to remove symlink legacy binary '{}'",
            candidate.display()
        );
    }
    if !lmeta.file_type().is_file() {
        bail!(
            "refusing to remove non-regular legacy binary '{}'",
            candidate.display()
        );
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (lmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            bail!(
                "refusing to remove reparse-point legacy binary '{}'",
                candidate.display()
            );
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let expected_uid = crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
        if lmeta.uid() != expected_uid {
            bail!(
                "refusing to remove legacy binary '{}' owned by UID {} (expected UID {expected_uid})",
                candidate.display(),
                lmeta.uid()
            );
        }
        let file = match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock())
            .open(&candidate)
        {
            Ok(f) => f,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                bail!(
                    "refusing to remove legacy binary '{}' (O_NOFOLLOW check failed): {err}",
                    candidate.display()
                );
            }
        };
        let fmeta = file.metadata()?;
        if !fmeta.file_type().is_file()
            || fmeta.uid() != expected_uid
            || fmeta.dev() != lmeta.dev()
            || fmeta.ino() != lmeta.ino()
        {
            bail!(
                "refusing to remove legacy binary '{}': target changed during O_NOFOLLOW verification",
                candidate.display()
            );
        }
        drop(file);
    }

    match std::fs::remove_file(&candidate) {
        Ok(()) => Ok(Some(candidate)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| {
            format!(
                "failed removing stale legacy binary '{}'",
                candidate.display()
            )
        }),
    }
    }
}

/// Safely removes an existing regular file owned by the current user, refusing symlinks,
/// directories, or foreign-owned files. Returns `Ok(true)` if removed, `Ok(false)` if absent.
pub(crate) fn remove_verified_regular_file(target: &Path) -> anyhow::Result<bool> {
    match std::fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("refusing to remove symlink '{}'", target.display());
            }
            if !meta.file_type().is_file() {
                bail!("refusing to remove non-regular file '{}'", target.display());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let expected_uid =
                    crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
                if meta.uid() != expected_uid {
                    bail!(
                        "refusing to remove '{}' owned by UID {} (expected {expected_uid})",
                        target.display(),
                        meta.uid()
                    );
                }
            }
            std::fs::remove_file(target)?;
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}

/// Builds the validated argv vector `[abs_binary, args...]` for the requested service.
///
/// Always bakes the resolved `--state-dir <abs>` into `hogman daemon` invocations to avoid
/// XDG / environment divergence between interactive login shells and launchd/systemd/Task Scheduler.
pub(crate) fn build_service_program_args(
    env: &ServiceEnv,
    req: &ServiceInstallRequest,
    verified_binary: &Path,
) -> anyhow::Result<Vec<String>> {
    if req.kind == ServiceKind::Hostd {
        bail!("{UNIFIED_HOSTD_SERVICE_ERROR}");
    }
    crate::dev_guard::ensure_not_prod_state_dir(&env.state_dir)?;
    let clean_bin = strip_windows_verbatim_prefix(verified_binary);
    let bin_str = path_to_safe_utf8("service binary", &clean_bin)?.to_owned();
    let abs_state = resolve_clean_absolute_path(&env.state_dir)?;
    let state_str = path_to_safe_utf8("state_dir", &abs_state)?.to_owned();
    Ok(vec![
        bin_str,
        "--state-dir".to_owned(),
        state_str,
        "daemon".to_owned(),
    ])
}

/// Resolves the target executable path for `hogman service install`.
pub fn resolve_service_binary(
    kind: ServiceKind,
    binary_override: Option<PathBuf>,
) -> anyhow::Result<PathBuf> {
    if kind == ServiceKind::Hostd {
        bail!("{UNIFIED_HOSTD_SERVICE_ERROR}");
    }
    match binary_override {
        Some(path) => Ok(path),
        None => std::env::current_exe().context("cannot determine current hogman executable path"),
    }
}

/// Installs and starts the requested per-user background service.
pub fn install_service(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    req: &ServiceInstallRequest,
) -> anyhow::Result<ServiceInstallOutcome> {
    if req.kind == ServiceKind::Hostd {
        bail!("{UNIFIED_HOSTD_SERVICE_ERROR}");
    }
    crate::dev_guard::ensure_not_prod_state_dir(&env.state_dir)?;
    match env.platform {
        ServicePlatform::Launchd => launchd::install(env, runner, req),
        ServicePlatform::Systemd => systemd::install(env, runner, req),
        ServicePlatform::Windows => windows::install(env, runner, req),
    }
}

/// Queries status for the requested per-user background service.
pub fn service_status(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    kind: ServiceKind,
) -> anyhow::Result<ServiceStatus> {
    match env.platform {
        ServicePlatform::Launchd => launchd::status(env, runner, kind),
        ServicePlatform::Systemd => systemd::status(env, runner, kind),
        ServicePlatform::Windows => windows::status(env, runner, kind),
    }
}

/// Starts an already-installed per-user background service.
pub fn start_service(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    kind: ServiceKind,
) -> anyhow::Result<String> {
    if kind == ServiceKind::Hostd {
        bail!("{UNIFIED_HOSTD_SERVICE_ERROR}");
    }
    match env.platform {
        ServicePlatform::Launchd => launchd::start(env, runner, kind),
        ServicePlatform::Systemd => systemd::start(env, runner, kind),
        ServicePlatform::Windows => windows::start(env, runner, kind),
    }
}

/// Stops a running per-user background service.
pub fn stop_service(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    kind: ServiceKind,
) -> anyhow::Result<String> {
    match env.platform {
        ServicePlatform::Launchd => launchd::stop(env, runner, kind),
        ServicePlatform::Systemd => systemd::stop(env, runner, kind),
        ServicePlatform::Windows => windows::stop(env, runner, kind),
    }
}

/// Restarts a per-user background service.
pub fn restart_service(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    kind: ServiceKind,
) -> anyhow::Result<String> {
    if kind == ServiceKind::Hostd {
        bail!("{UNIFIED_HOSTD_SERVICE_ERROR}");
    }
    match env.platform {
        ServicePlatform::Launchd => launchd::restart(env, runner, kind),
        ServicePlatform::Systemd => systemd::restart(env, runner, kind),
        ServicePlatform::Windows => windows::restart(env, runner, kind),
    }
}

/// Stops, disables/unloads, and removes a per-user background service.
pub fn uninstall_service(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    kind: ServiceKind,
) -> anyhow::Result<ServiceUninstallOutcome> {
    match env.platform {
        ServicePlatform::Launchd => launchd::uninstall(env, runner, kind),
        ServicePlatform::Systemd => systemd::uninstall(env, runner, kind),
        ServicePlatform::Windows => windows::uninstall(env, runner, kind),
    }
}

/// Summary returned by [`retire_legacy_user_hostd`] during unified-daemon cutover (`G9`, `S6`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyHostdRetirementReport {
    pub hostd_was_installed: bool,
    pub hostd_was_running: bool,
    pub daemon_was_installed: bool,
    pub daemon_was_running: bool,
    pub retired: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Result of [`install_unified_daemon_service`] combining legacy per-user `ServiceKind::Hostd`
/// retirement and `ServiceKind::Daemon` installation/start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedDaemonInstallOutcome {
    pub retirement: LegacyHostdRetirementReport,
    pub install: ServiceInstallOutcome,
}

/// Summary returned by [`migrate_legacy_hostd_state`] before `DaemonRuntime` starts pens (`G9`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegacyHostdMigrationReport {
    pub legacy_group_id: Option<GroupId>,
    pub moved_acme_from: Option<PathBuf>,
    pub moved_acme_to: Option<PathBuf>,
}

/// Retires ONLY the exact per-user legacy `hogman-hostd` unit (`~/Library/LaunchAgents/network.hogman.hostd.plist`,
/// `~/.config/systemd/user/hogman-hostd.service`, or Windows `\HogmanHostd`), NEVER touching
/// system-wide server units (e.g. `/etc/systemd/system/hogman-v2-ops-hostd.service`).
///
/// Records `hostd_was_running` and `daemon_was_running` BEFORE stopping/removing so callers
/// ensure `hogman-daemon` is running whenever either service was previously active (`S6`).
pub fn retire_legacy_user_hostd(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
) -> anyhow::Result<LegacyHostdRetirementReport> {
    let daemon_st = service_status(env, runner, ServiceKind::Daemon)?;
    let hostd_st = service_status(env, runner, ServiceKind::Hostd)?;

    let daemon_was_installed = daemon_st.installed;
    let daemon_was_running = daemon_st.running;
    let hostd_was_installed = hostd_st.installed;
    let hostd_was_running = hostd_st.running;
    let hostd_was_enabled = hostd_st.enabled;

    let (unit_path_before, wants_path_before) = match env.platform {
        ServicePlatform::Launchd => {
            let p = launchd::plist_path(env, ServiceKind::Hostd)?;
            let exists = std::fs::symlink_metadata(&p).is_ok();
            (exists.then_some(p), None)
        }
        ServicePlatform::Systemd => {
            let u = systemd::unit_path(env, ServiceKind::Hostd)?;
            let w = systemd::wants_symlink_path(env, ServiceKind::Hostd)?;
            let u_exists = std::fs::symlink_metadata(&u).is_ok();
            let w_exists = std::fs::symlink_metadata(&w).is_ok();
            (u_exists.then_some(u), w_exists.then_some(w))
        }
        ServicePlatform::Windows => (None, None),
    };

    let has_legacy_unit = hostd_was_installed
        || hostd_was_running
        || hostd_was_enabled
        || unit_path_before.is_some()
        || wants_path_before.is_some();

    if !has_legacy_unit {
        return Ok(LegacyHostdRetirementReport {
            hostd_was_installed,
            hostd_was_running,
            daemon_was_installed,
            daemon_was_running,
            retired: false,
            removed_paths: Vec::new(),
            warnings: Vec::new(),
        });
    }

    let uninstall = uninstall_service(env, runner, ServiceKind::Hostd)?;

    // B1 (S6/I-151): always re-query the service manager after uninstall and fail closed if the
    // legacy per-user hogman-hostd process is still running (e.g. launchctl bootout or systemctl
    // disable --now failed).
    verify_legacy_hostd_stopped(env, runner, hostd_was_running)?;

    let mut removed_paths = Vec::new();
    match env.platform {
        ServicePlatform::Launchd => {
            if let Some(p) = unit_path_before
                && std::fs::symlink_metadata(&p).is_err()
            {
                removed_paths.push(p.display().to_string());
            } else if uninstall.removed {
                removed_paths.push(uninstall.unit_path.clone());
            }
        }
        ServicePlatform::Systemd => {
            if let Some(u) = unit_path_before
                && std::fs::symlink_metadata(&u).is_err()
            {
                removed_paths.push(u.display().to_string());
            }
            if let Some(w) = wants_path_before
                && std::fs::symlink_metadata(&w).is_err()
            {
                removed_paths.push(w.display().to_string());
            }
        }
        ServicePlatform::Windows => {
            if uninstall.removed {
                removed_paths.push(uninstall.unit_path.clone());
            }
        }
    }

    Ok(LegacyHostdRetirementReport {
        hostd_was_installed,
        hostd_was_running,
        daemon_was_installed,
        daemon_was_running,
        retired: uninstall.removed || hostd_was_running || !removed_paths.is_empty(),
        removed_paths,
        warnings: uninstall.warnings,
    })
}

fn verify_legacy_hostd_stopped(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    was_running: bool,
) -> anyhow::Result<()> {
    match env.platform {
        ServicePlatform::Launchd => {
            let (max_wait, poll_interval) = runner.bootout_poll_budget();
            let deadline = Instant::now() + max_wait;
            loop {
                let post = launchd::status(env, runner, ServiceKind::Hostd).context(
                    "failed re-checking legacy LaunchAgent status after uninstall; refusing to assume hogman-hostd exited",
                )?;
                if !post.running {
                    return Ok(());
                }
                let now = Instant::now();
                if now >= deadline {
                    let pid_suffix = post.pid.map(|p| format!(" (pid {p})")).unwrap_or_default();
                    bail!(
                        "legacy LaunchAgent {} is still running{pid_suffix} after uninstall; stop it before starting unified hogman daemon to avoid duplicate NodeId collisions",
                        post.label
                    );
                }
                let sleep_for = if poll_interval.is_zero() {
                    Duration::ZERO
                } else {
                    poll_interval.min(deadline.saturating_duration_since(now))
                };
                if !sleep_for.is_zero() {
                    std::thread::sleep(sleep_for);
                }
            }
        }
        ServicePlatform::Systemd => {
            systemd::verify_stopped(env, runner, ServiceKind::Hostd, was_running)
        }
        ServicePlatform::Windows => {
            let post = windows::status(env, runner, ServiceKind::Hostd).context(
                "failed re-checking legacy Scheduled Task status after uninstall; refusing to assume hogman-hostd exited",
            )?;
            if post.running {
                bail!(
                    "legacy Scheduled Task {} is still running after uninstall; stop it before starting unified hogman daemon to avoid duplicate NodeId collisions",
                    post.label
                );
            }
            Ok(())
        }
    }
}

const MAX_LEGACY_HOSTD_PID_FILE_BYTES: usize = 64;

/// Fail-closed pre-activation guard (`B1`/`S6`/`I-151`): inspects legacy `<state_dir>/hostd.json`
/// (plus any custom `hostd_config_path` recorded in `ClientStore`) and refuses to activate pen
/// endpoints if the configured or default legacy `pid_file` names a live process or holds an
/// active PID flock.
///
/// Protects against hand-started or unretired standalone `hogman-hostd` processes sharing the
/// same `sk_transport` (`NodeId`) as unified `hogman daemon`.
pub fn ensure_no_live_legacy_hostd(state_dir: &Path) -> anyhow::Result<()> {
    let mut config_paths = vec![state_dir.join("hostd.json")];
    if let Ok(store) = crate::state::ClientStore::open_readonly(state_dir.to_path_buf()) {
        for rec in store.list_pens() {
            if let Some(ref cfg_path) = rec.hostd_config_path
                && !config_paths.iter().any(|p| p == cfg_path)
            {
                config_paths.push(cfg_path.clone());
            }
        }
    }

    for hostd_json in config_paths {
        let Some(raw) = crate::state::read_regular_file_owner_nofollow_bounded_optional(
            &hostd_json,
            MAX_LEGACY_HOSTD_JSON_BYTES,
        )?
        else {
            continue;
        };
        let doc: serde_json::Value = serde_json::from_slice(&raw).with_context(|| {
            format!(
                "failed parsing legacy hostd config {} while checking for a live legacy hogman-hostd",
                hostd_json.display()
            )
        })?;
        let pid_path = resolve_legacy_hostd_pid_path(state_dir, &hostd_json, &doc);
        if let Some(pid_path) = pid_path {
            check_legacy_pid_file_not_live(&hostd_json, &pid_path)?;
        }
    }
    Ok(())
}

fn resolve_legacy_hostd_pid_path(
    state_dir: &Path,
    hostd_json: &Path,
    doc: &serde_json::Value,
) -> Option<PathBuf> {
    if let Some(raw_pid) = doc.get("pid_file").and_then(serde_json::Value::as_str)
        && !raw_pid.trim().is_empty()
    {
        let p = PathBuf::from(raw_pid);
        return Some(if p.is_relative() {
            hostd_json.parent().map(|dir| dir.join(&p)).unwrap_or(p)
        } else {
            p
        });
    }
    if let Some(raw_shares) = doc.get("shares_file").and_then(serde_json::Value::as_str)
        && !raw_shares.trim().is_empty()
    {
        let sf = PathBuf::from(raw_shares);
        let sf = if sf.is_relative() {
            hostd_json.parent().map(|dir| dir.join(&sf)).unwrap_or(sf)
        } else {
            sf
        };
        if let Some(dir) = sf.parent() {
            return Some(dir.join("hostd.pid"));
        }
    }
    if let Some(gid_hex) = doc.get("group_id").and_then(serde_json::Value::as_str)
        && let Ok(gid) = GroupId::from_hex(gid_hex)
    {
        return Some(state_dir.join("pens").join(gid.to_hex()).join("hostd.pid"));
    }
    None
}

fn read_private_legacy_pid_file_optional(
    pid_path: &Path,
    max_bytes: usize,
) -> anyhow::Result<Option<Vec<u8>>> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        match std::fs::symlink_metadata(pid_path) {
            Ok(sym) => {
                if sym.file_type().is_symlink()
                    || (sym.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    bail!(
                        "refusing to read symlink/reparse legacy hostd pid_file {}",
                        pid_path.display()
                    );
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        }
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock());
    }
    let file = match opts.open(pid_path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            bail!(
                "failed opening legacy hostd pid_file {} with O_NOFOLLOW: {err}",
                pid_path.display()
            );
        }
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        bail!(
            "legacy hostd pid_file {} must be a regular file",
            pid_path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o7177) != 0 {
            bail!(
                "legacy hostd pid_file {} has unsafe permissions {:04o}; require owner-only regular file (0600 or 0400)",
                pid_path.display(),
                mode
            );
        }
        let expected_uid = crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
        if meta.uid() != expected_uid {
            bail!(
                "legacy hostd pid_file {} is owned by UID {}, expected UID {expected_uid}",
                pid_path.display(),
                meta.uid()
            );
        }
    }
    let limit = (max_bytes as u64).saturating_add(1);
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        bail!(
            "legacy hostd pid_file {} exceeds maximum {max_bytes} byte limit",
            pid_path.display()
        );
    }
    Ok(Some(bytes))
}

fn check_legacy_pid_file_not_live(hostd_json: &Path, pid_path: &Path) -> anyhow::Result<()> {
    let Some(raw_bytes) =
        read_private_legacy_pid_file_optional(pid_path, MAX_LEGACY_HOSTD_PID_FILE_BYTES)?
    else {
        return Ok(());
    };
    let raw = std::str::from_utf8(&raw_bytes).with_context(|| {
        format!(
            "legacy hostd pid_file {} (from {}) contains invalid UTF-8",
            pid_path.display(),
            hostd_json.display()
        )
    })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        bail!(
            "legacy hostd pid_file {} (from {}) contains invalid PID data; stop legacy hogman-hostd and remove it before starting unified hogman daemon",
            pid_path.display(),
            hostd_json.display()
        );
    }
    let pid: u32 = trimmed.parse().with_context(|| {
        format!(
            "legacy hostd pid_file {} (from {}) contains unparseable PID",
            pid_path.display(),
            hostd_json.display()
        )
    })?;
    if pid == 0 || pid > i32::MAX as u32 {
        bail!(
            "legacy hostd pid_file {} (from {}) contains invalid PID {pid}",
            pid_path.display(),
            hostd_json.display()
        );
    }

    // Prefer the authoritative sibling `<pid_path>.lock` flock written by `hogman-hostd`
    // (`write_pid_file`):
    // - If `<pid_path>.lock` exists and is locked (`WouldBlock`): legacy `hogman-hostd` is LIVE.
    // - If `<pid_path>.lock` exists and is unlocked (`Ok(())`): the previous `hogman-hostd`
    //   crashed/exited without removing `hostd.pid` (immune to OS PID reuse).
    // - If `<pid_path>.lock` does not exist (`NotFound`): fall back to OS PID liveness check so
    //   hand-started or older `hostd` processes writing only `pid_file` are still caught.
    let lock_path = crate::ops::pid_lock_path(pid_path);
    match probe_pid_lock_held(&lock_path)? {
        PidLockProbe::Held => {
            bail!(
                "refusing to activate pen endpoints: legacy hogman-hostd is still running (PID {pid}, active lock at {} referenced by {}); stop legacy hogman-hostd before starting unified hogman daemon to avoid duplicate NodeId collisions",
                lock_path.display(),
                hostd_json.display()
            );
        }
        PidLockProbe::Unlocked => {
            return Ok(());
        }
        PidLockProbe::Missing => {}
    }

    if pid == std::process::id() {
        // Without an active sibling `.lock`, a PID matching our own daemon process can only
        // come from OS PID reuse of a stale legacy `hostd.pid` file — never self-block.
        return Ok(());
    }

    if is_pid_alive(pid)? {
        bail!(
            "refusing to activate pen endpoints: legacy hostd pid_file {} (from {}) names a live process (PID {pid}); stop legacy hogman-hostd before starting unified hogman daemon to avoid duplicate NodeId collisions",
            pid_path.display(),
            hostd_json.display()
        );
    }
    Ok(())
}

enum PidLockProbe {
    Held,
    Unlocked,
    Missing,
}

fn probe_pid_lock_held(lock_path: &Path) -> anyhow::Result<PidLockProbe> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        match std::fs::symlink_metadata(lock_path) {
            Ok(sym) => {
                if sym.file_type().is_symlink()
                    || (sym.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    bail!(
                        "refusing to probe symlink/reparse PID lock file {}",
                        lock_path.display()
                    );
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(PidLockProbe::Missing),
            Err(err) => return Err(err.into()),
        }
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock());
    }
    let file = match opts.open(lock_path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(PidLockProbe::Missing),
        Err(err) => {
            bail!(
                "failed opening legacy hostd PID lock file {} with O_NOFOLLOW: {err}",
                lock_path.display()
            );
        }
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        bail!(
            "legacy hostd PID lock path {} must be a regular file",
            lock_path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o7177) != 0 {
            bail!(
                "legacy hostd PID lock file {} has unsafe permissions {:04o}; require owner-only regular file (0600 or 0400)",
                lock_path.display(),
                mode
            );
        }
        let expected_uid = crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
        if meta.uid() != expected_uid {
            bail!(
                "legacy hostd PID lock file {} is owned by UID {}, expected UID {expected_uid}",
                lock_path.display(),
                meta.uid()
            );
        }
    }
    match file.try_lock() {
        Err(std::fs::TryLockError::WouldBlock) => Ok(PidLockProbe::Held),
        Ok(()) => {
            let _ = file.unlock();
            Ok(PidLockProbe::Unlocked)
        }
        Err(std::fs::TryLockError::Error(err)) => {
            bail!(
                "failed probing legacy hostd PID lock file {}: {err}",
                lock_path.display()
            );
        }
    }
}

#[cfg(target_os = "linux")]
fn is_pid_alive(pid: u32) -> anyhow::Result<bool> {
    let status_path = format!("/proc/{pid}/status");
    match std::fs::read_to_string(&status_path) {
        Ok(text) => {
            let is_zombie = text.lines().any(|line| {
                line.strip_prefix("State:")
                    .is_some_and(|rest| rest.trim_start().starts_with('Z'))
            });
            Ok(!is_zombie)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => Ok(true),
        Err(err) => Err(err.into()),
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn is_pid_alive(pid: u32) -> anyhow::Result<bool> {
    let out = std::process::Command::new("/bin/ps")
        .args(["-o", "state=", "-p", &pid.to_string()])
        .stdin(Stdio::null())
        .output()
        .context("failed executing /bin/ps to verify legacy hostd PID liveness")?;
    if !out.status.success() {
        return Ok(false);
    }
    let state = String::from_utf8_lossy(&out.stdout);
    let trimmed = state.trim();
    if trimmed.is_empty() || trimmed.starts_with('Z') {
        return Ok(false);
    }
    Ok(true)
}

#[cfg(windows)]
fn is_pid_alive(pid: u32) -> anyhow::Result<bool> {
    let out = std::process::Command::new("tasklist.exe")
        .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
        .stdin(Stdio::null())
        .output()
        .context("failed executing tasklist.exe to verify legacy hostd PID liveness")?;
    if !out.status.success() {
        return Ok(false);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(text.contains(&format!(",\"{pid}\",")))
}

/// Retires any legacy per-user `ServiceKind::Hostd` FIRST, then installs `ServiceKind::Daemon`,
/// ensuring `hogman-daemon` is started whenever either `daemon` or retired `hostd` was running.
pub fn install_unified_daemon_service(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    binary_path: PathBuf,
) -> anyhow::Result<UnifiedDaemonInstallOutcome> {
    let retirement = retire_legacy_user_hostd(env, runner)?;
    let mut install = install_service(
        env,
        runner,
        &ServiceInstallRequest {
            kind: ServiceKind::Daemon,
            binary_path,
        },
    )?;

    if let ServiceInstallOutcome::Installed {
        ref mut started, ..
    } = install
        && !*started
        && (retirement.daemon_was_running || retirement.hostd_was_running)
    {
        start_service(env, runner, ServiceKind::Daemon)?;
        *started = true;
    }

    Ok(UnifiedDaemonInstallOutcome {
        retirement,
        install,
    })
}

const MAX_LEGACY_HOSTD_JSON_BYTES: usize = 1024 * 1024;
const MAX_ZEROIZE_BYTES: u64 = 64 * 1024 * 1024;
const ZEROIZE_CHUNK_BYTES: usize = 64 * 1024;

fn read_legacy_hostd_group_id(state_dir: &Path) -> anyhow::Result<Option<GroupId>> {
    let hostd_json = state_dir.join("hostd.json");
    let Some(raw) = crate::state::read_regular_file_owner_nofollow_bounded_optional(
        &hostd_json,
        MAX_LEGACY_HOSTD_JSON_BYTES,
    )?
    else {
        return Ok(None);
    };
    let doc: serde_json::Value = serde_json::from_slice(&raw).with_context(|| {
        format!(
            "failed parsing legacy hostd config {}",
            hostd_json.display()
        )
    })?;
    let Some(gid_hex) = doc.get("group_id").and_then(serde_json::Value::as_str) else {
        bail!(
            "legacy hostd config {} missing string group_id",
            hostd_json.display()
        );
    };
    let gid = GroupId::from_hex(gid_hex).with_context(|| {
        format!(
            "legacy hostd config {} contains invalid group_id",
            hostd_json.display()
        )
    })?;
    Ok(Some(gid))
}

/// Phase 1 of rollback-safe legacy workstation `hogman-hostd` migration (`G9`, `S6`):
/// - Safely reads `group_id` from `<state_dir>/hostd.json` (`O_NOFOLLOW`, regular file, same UID,
///   size-capped) BEFORE moving anything.
/// - If `<state_dir>/acme` is a real non-symlink directory owned by the current user and
///   `<state_dir>/pens/<gid>/acme` does not exist yet, moves `<state_dir>/acme` ->
///   `<state_dir>/pens/<gid>/acme`.
/// - Deliberately leaves `<state_dir>/hostd.key` and `<state_dir>/hostd.json` untouched until
///   [`finalize_legacy_hostd_cleanup`] confirms daemon cutover succeeded!
pub fn migrate_legacy_hostd_state(state_dir: &Path) -> anyhow::Result<LegacyHostdMigrationReport> {
    let Some(gid) = read_legacy_hostd_group_id(state_dir)? else {
        return Ok(LegacyHostdMigrationReport::default());
    };

    let legacy_acme = state_dir.join("acme");
    let acme_meta = match std::fs::symlink_metadata(&legacy_acme) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(LegacyHostdMigrationReport {
                legacy_group_id: Some(gid),
                moved_acme_from: None,
                moved_acme_to: None,
            });
        }
        Err(err) => return Err(err.into()),
    };

    if acme_meta.file_type().is_symlink() || !acme_meta.file_type().is_dir() {
        return Ok(LegacyHostdMigrationReport {
            legacy_group_id: Some(gid),
            moved_acme_from: None,
            moved_acme_to: None,
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let expected_uid = crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
        if acme_meta.uid() != expected_uid {
            bail!(
                "refusing to migrate legacy ACME directory '{}' owned by UID {} (expected UID {expected_uid})",
                legacy_acme.display(),
                acme_meta.uid()
            );
        }
    }

    let pens_dir = state_dir.join("pens");
    let pen_dir = pens_dir.join(gid.to_hex());
    let target_acme = pen_dir.join("acme");

    match std::fs::symlink_metadata(&target_acme) {
        Ok(_) => {
            return Ok(LegacyHostdMigrationReport {
                legacy_group_id: Some(gid),
                moved_acme_from: None,
                moved_acme_to: None,
            });
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    for dir in [&pens_dir, &pen_dir] {
        match std::fs::symlink_metadata(dir) {
            Ok(m) => {
                if m.file_type().is_symlink() || !m.file_type().is_dir() {
                    bail!(
                        "refusing legacy ACME migration: '{}' is a symlink or not a directory",
                        dir.display()
                    );
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                crate::state::ensure_private_dir(dir)?;
            }
            Err(err) => return Err(err.into()),
        }
    }

    std::fs::rename(&legacy_acme, &target_acme).with_context(|| {
        format!(
            "failed moving legacy ACME storage '{}' -> '{}'",
            legacy_acme.display(),
            target_acme.display()
        )
    })?;

    Ok(LegacyHostdMigrationReport {
        legacy_group_id: Some(gid),
        moved_acme_from: Some(legacy_acme),
        moved_acme_to: Some(target_acme),
    })
}

/// Phase 2 of rollback-safe legacy workstation `hogman-hostd` cutover (`G9`, `S6`):
/// Called AFTER `DaemonRuntime` has started and confirmed active pen endpoints.
///
/// Only when `<state_dir>/hostd.json`'s `group_id` is in `active_hosted_or_running_pens`
/// (or is no longer present in `ClientStore`):
/// - Zeroizes (overwrites bytes with `0` + `sync_all`) and unlinks `<state_dir>/hostd.key`
/// - Zeroizes and unlinks `<state_dir>/hostd.json`
///
/// Strictly enforces `O_NOFOLLOW` + regular file + same UID on every touched path.
pub fn finalize_legacy_hostd_cleanup(
    state_dir: &Path,
    active_hosted_or_running_pens: &HashSet<GroupId>,
) -> anyhow::Result<Vec<PathBuf>> {
    let Some(gid) = read_legacy_hostd_group_id(state_dir)? else {
        return Ok(Vec::new());
    };

    let safe_to_remove = if active_hosted_or_running_pens.contains(&gid) {
        true
    } else {
        match crate::state::ClientStore::open_readonly(state_dir.to_path_buf()) {
            Ok(store) => store.get_pen(&gid).is_none(),
            Err(_) => false,
        }
    };
    if !safe_to_remove {
        return Ok(Vec::new());
    }

    let mut removed = Vec::new();
    let hostd_key = state_dir.join("hostd.key");
    if zeroize_and_unlink_verified_file(&hostd_key)? {
        removed.push(hostd_key);
    }
    let hostd_json = state_dir.join("hostd.json");
    if zeroize_and_unlink_verified_file(&hostd_json)? {
        removed.push(hostd_json);
    }
    Ok(removed)
}

fn zeroize_and_unlink_verified_file(path: &Path) -> anyhow::Result<bool> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        match std::fs::symlink_metadata(path) {
            Ok(sym) => {
                if sym.file_type().is_symlink()
                    || (sym.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    bail!(
                        "refusing to remove symlink or reparse point '{}'",
                        path.display()
                    );
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err.into()),
        }
    }

    // Handle 0400 owner-owned key files cleanly while still refusing symlinks/foreign UIDs.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let expected_uid = crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
        let mut ro_opts = std::fs::OpenOptions::new();
        ro_opts
            .read(true)
            .custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock());
        let ro_file = match ro_opts.open(path) {
            Ok(f) => f,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(err) => {
                bail!(
                    "refusing to zeroize/unlink '{}' (O_NOFOLLOW open failed): {err}",
                    path.display()
                );
            }
        };
        let ro_meta = ro_file.metadata()?;
        if !ro_meta.file_type().is_file() {
            bail!(
                "refusing to zeroize/unlink non-regular file '{}'",
                path.display()
            );
        }
        if ro_meta.uid() != expected_uid {
            bail!(
                "refusing to zeroize/unlink '{}' owned by UID {} (expected UID {expected_uid})",
                path.display(),
                ro_meta.uid()
            );
        }
        let mode = ro_meta.permissions().mode() & 0o777;
        if (mode & 0o200) == 0 {
            ro_file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock());
    }
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            bail!(
                "refusing to zeroize/unlink '{}' (O_NOFOLLOW write open failed): {err}",
                path.display()
            );
        }
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        bail!(
            "refusing to zeroize/unlink non-regular file '{}'",
            path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let expected_uid = crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
        if meta.uid() != expected_uid {
            bail!(
                "refusing to zeroize/unlink '{}' owned by UID {} (expected UID {expected_uid})",
                path.display(),
                meta.uid()
            );
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            bail!(
                "refusing to zeroize/unlink reparse point '{}'",
                path.display()
            );
        }
    }

    let mut remaining = meta.len().min(MAX_ZEROIZE_BYTES);
    if remaining > 0 {
        let zeros = vec![0u8; ZEROIZE_CHUNK_BYTES.min(remaining as usize)];
        while remaining > 0 {
            let chunk = remaining.min(zeros.len() as u64) as usize;
            file.write_all(&zeros[..chunk])?;
            remaining -= chunk as u64;
        }
        file.sync_all()?;
    }
    drop(file);

    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}
