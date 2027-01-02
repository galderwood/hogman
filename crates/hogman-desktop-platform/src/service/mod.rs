//! Pure V2 per-user background service management (`hogman service`) with zero `sudo`
//! and strict `#4401` binary ownership/permission enforcement.
//!
//! Supported user-space service managers:
//! - macOS: `launchd` LaunchAgent (`~/Library/LaunchAgents/network.hogman.daemon.plist`,
//!   mode `0600`, `O_NOFOLLOW`)
//! - Linux: `systemd --user` (`~/.config/systemd/user/hogman-daemon.service`,
//!   mode `0644`, `O_NOFOLLOW`, `UMask=0077`, `NoNewPrivileges=yes`, `PrivateTmp=yes`,
//!   with quiet skip when user systemd is unavailable)
//! - Windows: per-user Scheduled Task (`\HogmanDaemon`, `ONLOGON`, zero UAC,
//!   direct `schtasks.exe` argv arrays — never `cmd /c`)

pub mod addon;
pub mod launchd;
pub mod systemd;
pub mod windows;

pub use addon::{
    ADDON_LOG_MAX_BYTES, AddonServiceInstallOutcome, AddonServiceStatus,
    AddonServiceUninstallOutcome, MAX_ADDON_EXEC_ARGS, MAX_ADDON_SERVICES,
    MAX_SERVICES_LEDGER_BYTES, ManagedAddonServiceSpec, ManagedServicesLedger,
    SERVICES_LEDGER_FILENAME, SERVICES_LEDGER_VERSION, VerifiedAddonServiceSpec,
    load_services_ledger_optional, refuse_root_for_addon_service, save_services_ledger,
    services_ledger_path, validate_addon_service_slug, verify_addon_cwd,
    verify_addon_service_spec,
};
pub use crate::windows_acl;

#[cfg(test)]
mod tests;

pub use windows_acl::verify_windows_staging_dir_acl;
pub use windows_acl::{
    WINDOWS_FORBIDDEN_WRITE_MASK, WINDOWS_TRUSTED_INSTALLER_SID, strip_windows_verbatim_prefix,
    strip_windows_verbatim_prefix_str, verify_windows_sddl_security,
};

use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};

/// Managed Hogman V2 per-user background service kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceKind {
    /// Unified desktop client and embedded hosting daemon (`hogman daemon`).
    Daemon,
}

impl ServiceKind {
    /// Short CLI/service identifier (`hogman-daemon` in prod;
    /// `hogman-dev-daemon` under `--features dev-client`).
    pub const fn service_name(self) -> &'static str {
        if hogman_client_core::dev_guard::IS_DEV_CLIENT {
            match self {
                Self::Daemon => "hogman-dev-daemon",
            }
        } else {
            match self {
                Self::Daemon => "hogman-daemon",
            }
        }
    }

    /// Human-readable description embedded in service descriptors.
    pub const fn description(self) -> &'static str {
        if hogman_client_core::dev_guard::IS_DEV_CLIENT {
            match self {
                Self::Daemon => "Hogman V2 dev-client background daemon (non-prod)",
            }
        } else {
            match self {
                Self::Daemon => "Hogman V2 background client daemon",
            }
        }
    }

    /// Foreground fallback command shown when no per-user service manager is active.
    pub const fn foreground_command(self) -> &'static str {
        if hogman_client_core::dev_guard::IS_DEV_CLIENT {
            match self {
                Self::Daemon => "hogman-dev daemon",
            }
        } else {
            match self {
                Self::Daemon => "hogman daemon",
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

/// Injectable command executor so unit tests exercise every platform manager without
/// invoking live `launchctl`, `systemctl`, `schtasks.exe`, or `reg.exe`.
pub trait CommandRunner: Send + Sync {
    fn run(&self, program: &str, args: &[String]) -> io::Result<CmdOutput>;
}

/// Default hard wall-clock deadline for service-manager subprocesses (`launchctl`, `systemctl`,
/// `schtasks.exe`, `reg.exe`).
pub const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum stdout or stderr bytes permitted from a single service-manager subprocess (D-56:
/// exceeding this limit fails closed with an error instead of silently truncating output).
const MAX_COMMAND_OUTPUT_BYTES: usize = 1024 * 1024;

/// Formats a timeout duration cleanly for user-facing diagnostics (e.g. `30s`, `150ms`).
pub fn format_timeout_duration(timeout: Duration) -> String {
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
pub fn run_std_command_bounded(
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
    /// Captured `SUDO_UID` environment variable on Unix (`None` when unset or on Windows).
    pub sudo_uid: Option<String>,
    /// Optional Windows current user SID (`S-1-...`, resolved automatically on Windows; injectable for cross-platform tests).
    pub windows_user_sid: Option<String>,
    /// Optional explicit `hogman` executable path used to populate `HOGMAN_BIN` in addon units
    /// (defaults to `std::env::current_exe()` when `None`).
    pub hogman_bin: Option<PathBuf>,
}

impl ServiceEnv {
    /// Builds a [`ServiceEnv`] from the current OS environment.
    pub fn from_system(state_dir: PathBuf) -> Self {
        #[cfg(windows)]
        let home_dir = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        #[cfg(not(windows))]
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
        #[cfg(unix)]
        let sudo_uid = std::env::var("SUDO_UID").ok().filter(|v| !v.is_empty());
        #[cfg(not(unix))]
        let sudo_uid = None;
        #[cfg(windows)]
        let windows_user_sid = windows_acl::current_windows_user_sid().ok();
        #[cfg(not(windows))]
        let windows_user_sid = None;

        Self {
            platform: ServicePlatform::current(),
            home_dir,
            xdg_config_home,
            xdg_runtime_dir,
            state_dir,
            service_dir_override: None,
            uid,
            sudo_uid,
            windows_user_sid,
            hogman_bin: None,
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
pub fn validate_no_control_chars(label: &str, value: &str) -> anyhow::Result<()> {
    if value.is_empty() {
        bail!("{label} must not be empty");
    }
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        bail!("{label} must not contain NUL or ASCII control characters");
    }
    Ok(())
}

/// XML-escapes an interpolated text string after rejecting NUL and ASCII control characters.
pub fn xml_escape_text(label: &str, value: &str) -> anyhow::Result<String> {
    validate_no_control_chars(label, value)?;
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    Ok(out)
}

/// Rejects NUL or ASCII control characters in a UTF-8 path and returns its string form.
pub fn path_to_safe_utf8<'a>(label: &str, path: &'a Path) -> anyhow::Result<&'a str> {
    let s = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("{label} path must be valid UTF-8"))?;
    validate_no_control_chars(label, s)?;
    Ok(s)
}

/// Resolves an arbitrary path to a clean absolute path without requiring the final component
/// to exist yet (canonicalizing the deepest existing ancestor).
pub fn resolve_clean_absolute_path(path: &Path) -> anyhow::Result<PathBuf> {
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
            let hint = macos_group_writable_dir_hint("binary", raw_parent, pmode);
            bail!(
                "refusing binary '{}': parent directory '{}' is group- or world-writable (mode {:04o}){hint}",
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

#[cfg(target_os = "macos")]
fn shell_single_quote_posix(raw: &str) -> String {
    let mut quoted = String::with_capacity(raw.len() + 2);
    quoted.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(ch);
        }
    }
    quoted.push('\'');
    quoted
}

#[cfg(unix)]
fn macos_group_writable_dir_hint(subject: &str, dir: &Path, dmode: u32) -> String {
    #[cfg(target_os = "macos")]
    {
        if (dmode & 0o020) != 0 && (dmode & 0o002) == 0 {
            let alternative = if subject == "cwd" {
                "point cwd at a directory you own"
            } else {
                "point exec[0] at a binary/venv you own"
            };
            let dir_display = dir.display().to_string();
            let quoted_dir = shell_single_quote_posix(&dir_display);
            return format!(
                " (on macOS Homebrew, tighten with `chmod g-w {quoted_dir}` or {alternative})"
            );
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (subject, dir, dmode);
    String::new()
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_ancestor_dir_policy_for(
    subject: &str,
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
        if subject == "cwd" && canon == dir {
            "working"
        } else {
            "parent"
        }
    } else {
        "ancestor"
    };
    if is_symlink || !is_dir {
        bail!(
            "refusing {subject} '{}': {label} directory '{}' must be a real directory (not a symlink)",
            canon.display(),
            dir.display()
        );
    }
    if duid != expected_uid && duid != 0 {
        bail!(
            "refusing {subject} '{}': {label} directory '{}' is owned by UID {duid} (expected {expected_uid} or root)",
            canon.display(),
            dir.display()
        );
    }
    if is_immediate_parent {
        if (dmode & 0o022) != 0 {
            let hint = macos_group_writable_dir_hint(subject, dir, dmode);
            bail!(
                "refusing {subject} '{}': {label} directory '{}' is group- or world-writable (mode {:04o}){hint}",
                canon.display(),
                dir.display(),
                dmode
            );
        }
    } else if (dmode & 0o022) != 0 && !(duid == 0 && (dmode & 0o1000) != 0) {
        let hint = macos_group_writable_dir_hint(subject, dir, dmode);
        bail!(
            "refusing {subject} '{}': ancestor directory '{}' is group- or world-writable without root-owned sticky bit (mode {:04o}, uid {duid}){hint}",
            canon.display(),
            dir.display(),
            dmode
        );
    }
    Ok(())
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
    verify_ancestor_dir_policy_for(
        "binary",
        canon,
        dir,
        is_immediate_parent,
        is_dir,
        is_symlink,
        duid,
        dmode,
        expected_uid,
    )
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
pub fn create_dir_all_with_mode(dir: &Path, create_mode: u32) -> anyhow::Result<()> {
    crate::state::create_dir_all_with_mode(dir, create_mode).map_err(anyhow::Error::from)
}

/// Atomically writes `bytes` to `target` with `O_NOFOLLOW`, owner verification, regular-file
/// verification, explicit mode enforcement, CSPRNG temp staging, and parent directory `fsync`.
pub fn atomic_write_verified_file(
    target: &Path,
    bytes: &[u8],
    file_mode: u32,
    create_dir_mode: u32,
) -> anyhow::Result<()> {
    crate::state::atomic_write_verified_file(target, bytes, file_mode, create_dir_mode)
        .map_err(anyhow::Error::from)
}

/// Safely removes an existing regular file owned by the current user, refusing symlinks,
/// directories, or foreign-owned files. Returns `Ok(true)` if removed, `Ok(false)` if absent.
pub fn remove_verified_regular_file(target: &Path) -> anyhow::Result<bool> {
    crate::state::remove_verified_regular_file(target).map_err(anyhow::Error::from)
}

/// Builds the validated argv vector `[abs_binary, args...]` for the requested service.
///
/// Always bakes the resolved `--state-dir <abs>` into `hogman daemon` invocations to avoid
/// XDG / environment divergence between interactive login shells and launchd/systemd/Task Scheduler.
pub(crate) fn build_service_program_args(
    env: &ServiceEnv,
    _req: &ServiceInstallRequest,
    verified_binary: &Path,
) -> anyhow::Result<Vec<String>> {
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
    _kind: ServiceKind,
    binary_override: Option<PathBuf>,
) -> anyhow::Result<PathBuf> {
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

/// Validates platform-specific constraints for an already-verified addon service specification
/// (used in `hogman apply` Phase 0 / `--dry-run` with zero side effects).
pub fn validate_addon_service_for_platform(
    env: &ServiceEnv,
    verified: &VerifiedAddonServiceSpec,
) -> anyhow::Result<()> {
    refuse_root_for_addon_service(env)?;
    match env.platform {
        ServicePlatform::Launchd => launchd::validate_addon_platform(env, verified),
        ServicePlatform::Systemd => systemd::validate_addon_platform(env, verified),
        ServicePlatform::Windows => windows::validate_addon_platform(env, verified),
    }
}

/// Installs (or updates) and starts a declarative per-user OS-native addon service (`D-129`).
pub fn install_addon_service(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    name: &str,
    spec: &ManagedAddonServiceSpec,
) -> anyhow::Result<AddonServiceInstallOutcome> {
    crate::dev_guard::ensure_not_prod_state_dir(&env.state_dir)?;
    refuse_root_for_addon_service(env)?;
    match env.platform {
        ServicePlatform::Launchd => launchd::install_addon(env, runner, name, spec),
        ServicePlatform::Systemd => systemd::install_addon(env, runner, name, spec),
        ServicePlatform::Windows => windows::install_addon(env, runner, name, spec),
    }
}

/// Queries status for a managed per-user addon service (`D-129`).
pub fn addon_service_status(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    name: &str,
) -> anyhow::Result<AddonServiceStatus> {
    refuse_root_for_addon_service(env)?;
    validate_addon_service_slug(name)?;
    match env.platform {
        ServicePlatform::Launchd => launchd::status_addon(env, runner, name),
        ServicePlatform::Systemd => systemd::status_addon(env, runner, name),
        ServicePlatform::Windows => windows::status_addon(env, runner, name),
    }
}

/// Starts an already-installed per-user addon service (`D-129`).
pub fn start_addon_service(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    name: &str,
) -> anyhow::Result<String> {
    refuse_root_for_addon_service(env)?;
    validate_addon_service_slug(name)?;
    match env.platform {
        ServicePlatform::Launchd => launchd::start_addon(env, runner, name),
        ServicePlatform::Systemd => systemd::start_addon(env, runner, name),
        ServicePlatform::Windows => windows::start_addon(env, runner, name),
    }
}

/// Stops a running per-user addon service (`D-129`).
pub fn stop_addon_service(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    name: &str,
) -> anyhow::Result<String> {
    refuse_root_for_addon_service(env)?;
    validate_addon_service_slug(name)?;
    match env.platform {
        ServicePlatform::Launchd => launchd::stop_addon(env, runner, name),
        ServicePlatform::Systemd => systemd::stop_addon(env, runner, name),
        ServicePlatform::Windows => windows::stop_addon(env, runner, name),
    }
}

/// Restarts a per-user addon service (`D-129`).
pub fn restart_addon_service(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    name: &str,
) -> anyhow::Result<String> {
    refuse_root_for_addon_service(env)?;
    validate_addon_service_slug(name)?;
    match env.platform {
        ServicePlatform::Launchd => launchd::restart_addon(env, runner, name),
        ServicePlatform::Systemd => systemd::restart_addon(env, runner, name),
        ServicePlatform::Windows => windows::restart_addon(env, runner, name),
    }
}

/// Stops, disables/unloads, and removes a managed per-user addon service unit (`D-129`).
pub fn uninstall_addon_service(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    name: &str,
) -> anyhow::Result<AddonServiceUninstallOutcome> {
    refuse_root_for_addon_service(env)?;
    validate_addon_service_slug(name)?;
    match env.platform {
        ServicePlatform::Launchd => launchd::uninstall_addon(env, runner, name),
        ServicePlatform::Systemd => systemd::uninstall_addon(env, runner, name),
        ServicePlatform::Windows => windows::uninstall_addon(env, runner, name),
    }
}

fn env_var_truthy(name: &str) -> bool {
    std::env::var(name).ok().is_some_and(|v| {
        let trimmed = v.trim();
        !trimmed.is_empty()
            && !trimmed.eq_ignore_ascii_case("0")
            && !trimmed.eq_ignore_ascii_case("false")
            && !trimmed.eq_ignore_ascii_case("no")
    })
}

/// Testable helper for [`maybe_uninstall_daemon_service_after_wipe`] accepting explicit runner
/// and `no_service_env` flag.
pub(crate) fn maybe_uninstall_daemon_service_after_wipe_with(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    remaining_pens: usize,
    using_default_state_dir: bool,
    no_service_env: bool,
) -> bool {
    if remaining_pens != 0 || !using_default_state_dir || no_service_env {
        return false;
    }
    match uninstall_service(env, runner, ServiceKind::Daemon) {
        Ok(outcome) => outcome.removed,
        Err(err) => {
            tracing::warn!(
                service = ServiceKind::Daemon.service_name(),
                %err,
                "failed uninstalling per-user service during pen wipe"
            );
            false
        }
    }
}

/// Best-effort uninstall of the per-user daemon service after wiping the final local pen.
///
/// Only runs when `remaining_pens == 0`, `using_default_state_dir` is `true`, and
/// `HOGMAN_NO_SERVICE` is unset/falsy. Returns `true` iff a service descriptor was removed.
pub fn maybe_uninstall_daemon_service_after_wipe(
    state_dir: &Path,
    remaining_pens: usize,
    using_default_state_dir: bool,
) -> bool {
    let env = ServiceEnv::from_system(state_dir.to_path_buf());
    let runner = SystemCommandRunner::new();
    maybe_uninstall_daemon_service_after_wipe_with(
        &env,
        &runner,
        remaining_pens,
        using_default_state_dir,
        env_var_truthy("HOGMAN_NO_SERVICE"),
    )
}
