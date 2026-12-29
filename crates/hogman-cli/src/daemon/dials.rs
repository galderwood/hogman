//! Per-pen persistent `ALPN_STREAM` dial specification (`<state_dir>/pens/<gid_hex>/dials.json`),
//! lazy on-demand [`DialSupervisor`], per-dial flap-damped host-only [`DaemonEvent::DialStateChanged`]
//! emitter, and live ephemeral dial tracking (`RT-1`, `RT-2`, `RT-5`, `RT-6`, `RT-7`, `RT-8`).

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

use anyhow::bail;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use hogman_dag::{Ed25519PublicKey, GroupId};
use hogman_hostd::config::{
    read_strict_owner_file, read_strict_owner_file_optional, write_strict_owner_file,
};
#[cfg(unix)]
use hogman_hostd::sidecar::validate_unix_socket_path;
#[cfg(unix)]
use hogman_hostd::ssrf::ForbiddenUnixPathGuard;
use hogman_hostd::ssrf::{DialGuard, unmap_ip};
use hogman_net::endpoint::ManagedPenEndpoint;
use hogman_net::stream::validate_stream_service_slug;
use hogman_net::transport::PeerEndpointAddr;

use crate::peer_uid::verify_loopback_tcp_peer_uid;
use crate::state::validate_control_plane_url;
use crate::stream_forward::{
    HTTP_400_BAD_REQUEST_RESPONSE, HTTP_403_FORBIDDEN_RESPONSE,
    HTTP_503_SERVICE_UNAVAILABLE_RESPONSE, HTTP_MODE_HEAD_READ_TIMEOUT, HttpHeadInspectOutcome,
    HttpHostPolicy, MAX_LOCAL_STREAM_FORWARD_CONNS, RAW_TCP_PREFIX_INSPECT_TIMEOUT,
    RawTcpInspectOutcome, StreamClientConnection, StreamOpenError, ValidatedHttp1Request,
    build_stream_bind_preamble, inspect_raw_tcp_initial_bytes, read_and_validate_http1_head,
    splice_quic_and_http1_stream, splice_quic_and_stream,
};
#[cfg(unix)]
use crate::stream_forward::{HardenedUnixSocketGuard, bind_hardened_stream_unix_listener_pre_registered};

use super::events::{DaemonEvent, DaemonEventBus};
use super::resolver::LivePenRouteTable;
use super::runtime::DaemonInner;

/// Current schema version for [`LocalDialsFile`].
pub const LOCAL_DIALS_FILE_VERSION: u32 = 1;

/// Maximum persistent `ALPN_STREAM` dials allowed per pen (`RT-8`).
pub const MAX_PERSISTENT_DIALS_PER_PEN: usize = 32;

/// Maximum persistent `ALPN_STREAM` dials allowed across all pens on one host (`RT-8`).
pub const MAX_PERSISTENT_DIALS_TOTAL: usize = 64;

/// Maximum allowed size of a local `dials.json` file (`256 KiB`).
pub const MAX_LOCAL_DIALS_FILE_BYTES: u64 = 256 * 1024;

/// Minimum interval between non-terminal `DialStateChanged` events per dial (`1 s`, `RT-1`).
pub const DIAL_STATE_MIN_EMIT_INTERVAL: Duration = Duration::from_secs(1);

/// Slow bind retry interval when a dial enters `bind_error` (e.g. missing `0700` tmpfs parent dir, `RT-7`).
pub const DIAL_BIND_ERROR_RETRY_INTERVAL: Duration = Duration::from_secs(30);

/// Idle duration after which a cached QUIC connection with zero active streams is closed (`5 m`, `RT-6`).
pub const DIAL_IDLE_CONN_CLOSE_AFTER: Duration = Duration::from_secs(5 * 60);

/// Wall-clock vs monotonic-clock jump threshold triggering `endpoint.network_change()` (`15 s`, `RT-6`).
pub const DIAL_SLEEP_WAKE_JUMP_THRESHOLD: Duration = Duration::from_secs(15);

/// Initial exponential reconnect backoff after repeated QUIC transport failures (`250 ms`, `PERF-005`).
pub const DIAL_BACKOFF_INITIAL: Duration = Duration::from_millis(250);

/// Maximum exponential reconnect backoff after repeated QUIC transport failures (`30 s`).
pub const DIAL_BACKOFF_MAX: Duration = Duration::from_secs(30);

/// Housekeeping poll cadence inside each managed persistent dial loop.
const DIAL_HOUSEKEEPING_TICK: Duration = Duration::from_secs(5);

/// Returns the default per-pen `0600` `dials.json` path (`<state_dir>/pens/<gid_hex>/dials.json`).
pub fn default_dials_file_path(state_dir: &Path, group_id: &GroupId) -> PathBuf {
    state_dir
        .join("pens")
        .join(group_id.to_hex())
        .join("dials.json")
}

/// Per-pen local `dials.json` schema (`0600 | O_NOFOLLOW`, `<= 256 KiB`, `deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalDialsFile {
    /// Schema version (must equal [`LOCAL_DIALS_FILE_VERSION`] = `1`).
    pub version: u32,
    /// Persistent `ALPN_STREAM` dial specifications managed by `DialSupervisor`.
    #[serde(default)]
    pub dials: Vec<LocalDialSpec>,
}

impl Default for LocalDialsFile {
    fn default() -> Self {
        Self::empty()
    }
}

/// A single persistent `ALPN_STREAM` dial specification in [`LocalDialsFile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalDialSpec {
    /// Unique per-pen dial alias (`validate_stream_service_slug`, `3..=32` chars).
    pub name: String,
    /// Remote `ALPN_STREAM` service slug (`validate_stream_service_slug`, `3..=32` chars).
    pub service: String,
    /// Pinned exact 64-hex Ed25519 remote peer public key (`!= own_device_pubkey`).
    pub peer_id: String,
    /// Loopback TCP bind address (fixed port `>= 1024`; port `0` rejected for persisted dials).
    /// Exactly one of `bind_tcp` or `bind_unix` must be `Some`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_tcp: Option<SocketAddr>,
    /// Absolute owner-only Unix socket path (`<= 103` bytes, never `unix://`).
    /// Exactly one of `bind_tcp` or `bind_unix` must be `Some`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_unix: Option<String>,
    /// Enable validated single-request HTTP/1.1 mode (supported on both `bind_tcp` and
    /// `bind_unix` with loopback-only `Host`, origin-form target, no `Upgrade`, and 100-header cap).
    #[serde(default)]
    pub http_mode: bool,
    /// Explicitly permit connecting via `hogman-relay` (default `false` = direct-only).
    #[serde(default)]
    pub allow_relay: bool,
}

/// Typed bind target extracted from a validated [`LocalDialSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DialBindTarget {
    Tcp(SocketAddr),
    Unix(PathBuf),
}

impl DialBindTarget {
    pub fn display_string(&self) -> String {
        match self {
            Self::Tcp(addr) => addr.to_string(),
            Self::Unix(path) => path.display().to_string(),
        }
    }
}

/// Validated runtime representation of one [`LocalDialSpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedDialSpec {
    pub name: String,
    pub service: String,
    pub peer_id: Ed25519PublicKey,
    pub peer_id_hex: String,
    pub bind: DialBindTarget,
    pub http_mode: bool,
    pub allow_relay: bool,
}

impl LocalDialSpec {
    /// Constructs a persistent loopback TCP dial specification.
    pub fn tcp(
        name: impl Into<String>,
        service: impl Into<String>,
        peer_id: impl Into<String>,
        bind_tcp: SocketAddr,
    ) -> Self {
        Self {
            name: name.into(),
            service: service.into(),
            peer_id: peer_id.into().trim().to_ascii_lowercase(),
            bind_tcp: Some(bind_tcp),
            bind_unix: None,
            http_mode: false,
            allow_relay: false,
        }
    }

    /// Constructs a persistent Unix domain socket dial specification.
    pub fn unix(
        name: impl Into<String>,
        service: impl Into<String>,
        peer_id: impl Into<String>,
        bind_unix: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            service: service.into(),
            peer_id: peer_id.into().trim().to_ascii_lowercase(),
            bind_tcp: None,
            bind_unix: Some(bind_unix.into()),
            http_mode: false,
            allow_relay: false,
        }
    }

    /// Validates this dial specification against slug grammar, exact 64-hex non-self `peer_id`,
    /// typed bind constraints (`>= 1024` loopback TCP or `<= 103` B absolute UDS), `http_mode`
    /// compatibility, and static [`DialGuard`] rules.
    pub fn validate(
        &self,
        own_device_pubkey: &Ed25519PublicKey,
        dial_guard: &DialGuard,
    ) -> anyhow::Result<ValidatedDialSpec> {
        let name = validate_stream_service_slug(&self.name)
            .map_err(|err| anyhow::anyhow!("invalid dial name {:?}: {err}", self.name))?;
        let service = validate_stream_service_slug(&self.service)
            .map_err(|err| anyhow::anyhow!("invalid dial service {:?}: {err}", self.service))?;

        if self.peer_id.len() != 64 || !self.peer_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!(
                "dial {:?} peer_id must be an exact 64-hex Ed25519 public key",
                name
            );
        }
        let peer_id_hex = self.peer_id.to_ascii_lowercase();
        let peer_id = Ed25519PublicKey::from_hex(&peer_id_hex)
            .map_err(|err| anyhow::anyhow!("dial {:?} invalid peer_id: {err}", name))?;
        peer_id
            .validate()
            .map_err(|err| anyhow::anyhow!("dial {:?} invalid Ed25519 peer_id: {err}", name))?;
        if peer_id == *own_device_pubkey {
            bail!(
                "dial {:?} refuses self-peer {}; connect directly to the local service instead",
                name,
                peer_id_hex
            );
        }

        let bind = match (&self.bind_tcp, &self.bind_unix) {
            (Some(addr), None) => {
                let canonical_ip = unmap_ip(addr.ip());
                if !canonical_ip.is_loopback() {
                    bail!(
                        "dial {:?} bind_tcp {addr} must be a loopback address (127.0.0.1 or ::1)",
                        name
                    );
                }
                if addr.port() == 0 {
                    bail!(
                        "dial {:?} bind_tcp port 0 is forbidden for persisted dials; choose a fixed port >= 1024",
                        name
                    );
                }
                if addr.port() < 1024 {
                    bail!(
                        "dial {:?} bind_tcp port {} must be >= 1024 for persisted dials",
                        name,
                        addr.port()
                    );
                }
                DialBindTarget::Tcp(SocketAddr::new(canonical_ip, addr.port()))
            }
            (None, Some(raw_unix)) => {
                #[cfg(not(unix))]
                {
                    let _ = (raw_unix, dial_guard);
                    bail!(
                        "dial {:?} bind_unix is not supported on Windows (use loopback TCP bind_tcp instead)",
                        name
                    );
                }
                #[cfg(unix)]
                {
                    if raw_unix.starts_with("unix://") {
                        bail!(
                            "dial {:?} bind_unix must be a raw absolute filesystem path, not a unix:// URL",
                            name
                        );
                    }
                    let validated_path = validate_unix_socket_path(raw_unix).map_err(|err| {
                        anyhow::anyhow!("dial {:?} invalid bind_unix path: {err}", name)
                    })?;
                    dial_guard
                        .check_unix_socket_path_static(&validated_path)
                        .map_err(|err| {
                            anyhow::anyhow!("dial {:?} bind_unix blocked by DialGuard: {err}", name)
                        })?;
                    DialBindTarget::Unix(validated_path)
                }
            }
            (Some(_), Some(_)) => {
                bail!(
                    "dial {:?} must set exactly one of bind_tcp or bind_unix, not both",
                    name
                );
            }
            (None, None) => {
                bail!("dial {:?} must set either bind_tcp or bind_unix", name);
            }
        };

        Ok(ValidatedDialSpec {
            name,
            service,
            peer_id,
            peer_id_hex,
            bind,
            http_mode: self.http_mode,
            allow_relay: self.allow_relay,
        })
    }
}

impl LocalDialsFile {
    /// Creates a new v1 [`LocalDialsFile`].
    pub fn new(dials: Vec<LocalDialSpec>) -> Self {
        Self {
            version: LOCAL_DIALS_FILE_VERSION,
            dials,
        }
    }

    /// Creates an empty v1 [`LocalDialsFile`].
    pub fn empty() -> Self {
        Self::new(Vec::new())
    }

    /// Inserts or replaces a dial specification keyed strictly by unique `name`.
    pub fn upsert_dial(&mut self, mut spec: LocalDialSpec) {
        spec.peer_id = spec.peer_id.trim().to_ascii_lowercase();
        if let Some(existing) = self.dials.iter_mut().find(|d| d.name == spec.name) {
            *existing = spec;
        } else {
            self.dials.push(spec);
        }
        self.dials.sort_by(|a, b| a.name.cmp(&b.name));
    }

    /// Removes a dial specification keyed strictly by unique `name`, returning `true` if removed.
    pub fn remove_dial(&mut self, name: &str) -> bool {
        let before = self.dials.len();
        self.dials.retain(|d| d.name != name);
        self.dials.len() != before
    }

    /// Loads and parses a [`LocalDialsFile`] from disk with strict `0600`/`0400` + `O_NOFOLLOW`.
    pub fn load_from_file(path: &Path) -> anyhow::Result<Self> {
        let raw = read_strict_owner_file(path, MAX_LOCAL_DIALS_FILE_BYTES)?;
        parse_local_dials_json(path, &raw)
    }

    /// Loads a [`LocalDialsFile`] if it exists, returning `Ok(None)` ONLY on genuine `ENOENT`.
    pub fn load_from_file_optional(path: &Path) -> anyhow::Result<Option<Self>> {
        let Some(raw) = read_strict_owner_file_optional(path, MAX_LOCAL_DIALS_FILE_BYTES)? else {
            return Ok(None);
        };
        Ok(Some(parse_local_dials_json(path, &raw)?))
    }

    /// Atomically writes this [`LocalDialsFile`] with strict `0600 | O_NOFOLLOW` protection.
    pub fn save_to_file(&self, path: &Path) -> anyhow::Result<()> {
        if self.version != LOCAL_DIALS_FILE_VERSION {
            bail!(
                "refusing to write LocalDialsFile with unsupported version {} (expected {LOCAL_DIALS_FILE_VERSION})",
                self.version
            );
        }
        if self.dials.len() > MAX_PERSISTENT_DIALS_PER_PEN {
            bail!(
                "refusing to write LocalDialsFile with {} dials (maximum {MAX_PERSISTENT_DIALS_PER_PEN} per pen)",
                self.dials.len()
            );
        }
        let bytes = serde_json::to_vec_pretty(self)?;
        write_strict_owner_file(path, &bytes, MAX_LOCAL_DIALS_FILE_BYTES)?;
        Ok(())
    }

    /// Validates every entry in this file, enforcing `version == 1`, per-pen cap (`32`),
    /// unique `name`, non-duplicate bind targets within the file, and [`LocalDialSpec::validate`].
    pub fn validate_entries(
        &self,
        own_device_pubkey: &Ed25519PublicKey,
        dial_guard: &DialGuard,
    ) -> anyhow::Result<Vec<ValidatedDialSpec>> {
        if self.version != LOCAL_DIALS_FILE_VERSION {
            bail!(
                "unsupported LocalDialsFile version {} (expected {LOCAL_DIALS_FILE_VERSION})",
                self.version
            );
        }
        if self.dials.len() > MAX_PERSISTENT_DIALS_PER_PEN {
            bail!(
                "persistent dial count {} exceeds maximum ({MAX_PERSISTENT_DIALS_PER_PEN}) per pen",
                self.dials.len()
            );
        }

        let mut out = Vec::with_capacity(self.dials.len());
        let mut seen_names = HashSet::with_capacity(self.dials.len());
        let mut seen_binds = HashSet::with_capacity(self.dials.len());
        for spec in &self.dials {
            let validated = spec.validate(own_device_pubkey, dial_guard)?;
            if !seen_names.insert(validated.name.clone()) {
                bail!("duplicate persistent dial name {:?} in dials.json", validated.name);
            }
            if !seen_binds.insert(validated.bind.clone()) {
                bail!(
                    "duplicate bind target {} in dials.json",
                    validated.bind.display_string()
                );
            }
            out.push(validated);
        }
        Ok(out)
    }
}

fn parse_local_dials_json(path: &Path, raw: &str) -> anyhow::Result<LocalDialsFile> {
    let parsed: LocalDialsFile = serde_json::from_str(raw).map_err(|err| {
        anyhow::anyhow!("failed to parse local dials file {}: {err}", path.display())
    })?;
    if parsed.version != LOCAL_DIALS_FILE_VERSION {
        bail!(
            "unsupported local dials file {} version {} (expected {LOCAL_DIALS_FILE_VERSION})",
            path.display(),
            parsed.version
        );
    }
    Ok(parsed)
}

/// Read-only listing entry returned by `hogman dial --list [--json]` and `ipc.sock` `list_dials`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DialListEntry {
    pub pen_slug: String,
    pub group_id: String,
    pub name: String,
    pub service: String,
    pub peer_id: String,
    pub bind: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_reason: Option<String>,
    pub persistent: bool,
    pub http_mode: bool,
    pub allow_relay: bool,
}

/// Live daemon-tracked ephemeral `hogman dial` session entry (`RT-8`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EphemeralDialEntry {
    pub service: String,
    pub peer_id: String,
    pub bind: String,
    pub http_mode: bool,
    pub allow_relay: bool,
    pub state: String,
}

/// RAII guard removing a tracked ephemeral dial from [`super::runtime::RunningPen::ephemeral_dials`]
/// on drop (`RT-8`).
pub(super) struct EphemeralDialGuard {
    map: Arc<DashMap<u64, EphemeralDialEntry>>,
    id: u64,
}

impl EphemeralDialGuard {
    pub(super) fn register(
        map: Arc<DashMap<u64, EphemeralDialEntry>>,
        id: u64,
        entry: EphemeralDialEntry,
    ) -> Self {
        map.insert(id, entry);
        Self { map, id }
    }
}

impl Drop for EphemeralDialGuard {
    fn drop(&mut self) {
        self.map.remove(&self.id);
    }
}

/// RAII guard claiming exclusive ownership of one loopback TCP bind address across all pens
/// and registering its port in `DaemonInner`'s refcounted `DialGuard.forbidden_self_ports` (`RT-5`).
pub(super) struct ClaimedDialTcpGuard {
    inner: Arc<DaemonInner>,
    addr: SocketAddr,
}

impl ClaimedDialTcpGuard {
    pub(super) fn try_claim(inner: Arc<DaemonInner>, addr: SocketAddr) -> anyhow::Result<Self> {
        let canonical = SocketAddr::new(unmap_ip(addr.ip()), addr.port());
        {
            let mut claimed = inner
                .claimed_dial_tcp_binds
                .lock()
                .expect("claimed_dial_tcp_binds lock poisoned");
            if !claimed.insert(canonical) {
                bail!(
                    "loopback TCP bind address {canonical} is already claimed by another dial"
                );
            }
        }
        inner.register_forbidden_port(canonical.port());
        Ok(Self {
            inner,
            addr: canonical,
        })
    }
}

impl Drop for ClaimedDialTcpGuard {
    fn drop(&mut self) {
        self.inner.unregister_forbidden_port(self.addr.port());
        let mut claimed = self
            .inner
            .claimed_dial_tcp_binds
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        claimed.remove(&self.addr);
    }
}

/// Per-dial coalescer and flap damper for [`DaemonEvent::DialStateChanged`] (`RT-1`):
/// - Suppresses identical `(state, reason)` repeats.
/// - Emits terminal states (`"stopped"`, `"denied"`) immediately (bypassing the 1s interval).
/// - Rate-limits non-terminal transitions (`"idle"`, `"connected"`, `"reconnecting"`, `"bind_error"`)
///   to at most 1 emission per `min_interval` (`1 s`), coalescing intermediate flaps and flushing
///   the final settled state once `min_interval` elapses so subscribers never get stuck on stale
///   transitional state.
#[derive(Debug, Clone)]
pub struct DialEventDamper {
    last_emitted: Option<(String, Option<String>)>,
    last_emitted_at: Option<Instant>,
    pending: Option<(String, Option<String>)>,
    min_interval: Duration,
}

impl Default for DialEventDamper {
    fn default() -> Self {
        Self::new(DIAL_STATE_MIN_EMIT_INTERVAL)
    }
}

impl DialEventDamper {
    pub fn new(min_interval: Duration) -> Self {
        Self {
            last_emitted: None,
            last_emitted_at: None,
            pending: None,
            min_interval,
        }
    }

    /// Records a state transition at `now`. Returns `Some((state, reason))` if it should be
    /// emitted immediately, or `None` if deduplicated or damped into `pending`.
    pub fn record(
        &mut self,
        state: &str,
        reason: Option<&str>,
        now: Instant,
    ) -> Option<(String, Option<String>)> {
        let next = (state.to_owned(), reason.map(ToOwned::to_owned));
        let is_terminal = matches!(state, "stopped" | "denied");

        if self.last_emitted.as_ref() == Some(&next) {
            self.pending = None;
            return None;
        }

        let interval_elapsed = self
            .last_emitted_at
            .is_none_or(|t| now.saturating_duration_since(t) >= self.min_interval);
        if is_terminal || interval_elapsed {
            self.pending = None;
            self.last_emitted = Some(next.clone());
            self.last_emitted_at = Some(now);
            return Some(next);
        }

        self.pending = Some(next);
        None
    }

    /// Returns the next deadline at which a damped pending state transition should be flushed.
    pub fn next_flush_deadline(&self) -> Option<Instant> {
        if self.pending.is_some() {
            self.last_emitted_at.map(|t| t + self.min_interval)
        } else {
            None
        }
    }

    /// Flushes a pending damped state transition if `min_interval` has elapsed by `now`.
    pub fn flush_if_due(&mut self, now: Instant) -> Option<(String, Option<String>)> {
        let last_at = self.last_emitted_at?;
        if now.saturating_duration_since(last_at) < self.min_interval {
            return None;
        }
        let pend = self.pending.take()?;
        if self.last_emitted.as_ref() == Some(&pend) {
            return None;
        }
        self.last_emitted = Some(pend.clone());
        self.last_emitted_at = Some(now);
        Some(pend)
    }
}

/// Detects host sleep/wake jumps by comparing wall-clock [`SystemTime`] against monotonic
/// [`Instant`] elapsed intervals (`> 15 s` divergence -> call `endpoint.network_change()`, `RT-6`).
#[derive(Debug, Clone)]
pub struct SleepWakeDetector {
    last_mono: Instant,
    last_wall: SystemTime,
    threshold: Duration,
}

impl Default for SleepWakeDetector {
    fn default() -> Self {
        Self::new(DIAL_SLEEP_WAKE_JUMP_THRESHOLD)
    }
}

impl SleepWakeDetector {
    pub fn new(threshold: Duration) -> Self {
        Self {
            last_mono: Instant::now(),
            last_wall: SystemTime::now(),
            threshold,
        }
    }

    /// Checks whether a sleep/wake clock jump exceeding `threshold` occurred since the previous
    /// observation and advances the stored baseline.
    pub fn check_jumped(&mut self, now_mono: Instant, now_wall: SystemTime) -> bool {
        let mono_elapsed = now_mono.saturating_duration_since(self.last_mono);
        let jumped = match now_wall.duration_since(self.last_wall) {
            Ok(wall_elapsed) => wall_elapsed.abs_diff(mono_elapsed) > self.threshold,
            Err(backwards) => backwards.duration() > self.threshold,
        };
        self.last_mono = now_mono;
        self.last_wall = now_wall;
        jumped
    }
}

/// Configurable timings for [`DialSupervisor`] (production defaults with test overrides).
#[derive(Debug, Clone, Copy)]
pub(super) struct DialSupervisorTimings {
    pub bind_error_retry_interval: Duration,
    pub idle_conn_close_after: Duration,
    pub backoff_initial: Duration,
    pub backoff_max: Duration,
    pub housekeeping_tick: Duration,
    pub event_min_interval: Duration,
    pub connect_timeout: Option<Duration>,
}

impl Default for DialSupervisorTimings {
    fn default() -> Self {
        Self {
            bind_error_retry_interval: DIAL_BIND_ERROR_RETRY_INTERVAL,
            idle_conn_close_after: DIAL_IDLE_CONN_CLOSE_AFTER,
            backoff_initial: DIAL_BACKOFF_INITIAL,
            backoff_max: DIAL_BACKOFF_MAX,
            housekeeping_tick: DIAL_HOUSEKEEPING_TICK,
            event_min_interval: DIAL_STATE_MIN_EMIT_INTERVAL,
            connect_timeout: None,
        }
    }
}

struct ManagedDialHandle {
    spec: ValidatedDialSpec,
    cancel: CancellationToken,
    stop_reason: Arc<std::sync::Mutex<Option<&'static str>>>,
    task: JoinHandle<()>,
}

/// Per-pen lazy-connect persistent `ALPN_STREAM` dial supervisor (`RT-1`, `RT-2`, `RT-5`,
/// `RT-6`, `RT-7`, `RT-8`).
pub(super) struct DialSupervisor {
    pen_slug: String,
    group_id: GroupId,
    own_device_pubkey: Ed25519PublicKey,
    endpoint: Arc<ManagedPenEndpoint>,
    routes: Arc<RwLock<LivePenRouteTable>>,
    routes_version: watch::Sender<u64>,
    pen_cancel: CancellationToken,
    dial_guard: DialGuard,
    event_bus: DaemonEventBus,
    allow_insecure_http: bool,
    timings: DialSupervisorTimings,
    entries: Arc<DashMap<String, DialListEntry>>,
    managed: Mutex<HashMap<String, ManagedDialHandle>>,
}

impl DialSupervisor {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        pen_slug: String,
        group_id: GroupId,
        own_device_pubkey: Ed25519PublicKey,
        endpoint: Arc<ManagedPenEndpoint>,
        routes: Arc<RwLock<LivePenRouteTable>>,
        routes_version: watch::Sender<u64>,
        pen_cancel: CancellationToken,
        dial_guard: DialGuard,
        event_bus: DaemonEventBus,
        allow_insecure_http: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            pen_slug,
            group_id,
            own_device_pubkey,
            endpoint,
            routes,
            routes_version,
            pen_cancel,
            dial_guard,
            event_bus,
            allow_insecure_http,
            timings: DialSupervisorTimings::default(),
            entries: Arc::new(DashMap::new()),
            managed: Mutex::new(HashMap::new()),
        })
    }

    /// Returns a deterministic snapshot of all persistent dials managed for this pen.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) fn list_dials(&self) -> Vec<DialListEntry> {
        let mut out: Vec<DialListEntry> = self.entries.iter().map(|e| e.value().clone()).collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Returns the number of persistent dials currently managed by this pen's supervisor.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) fn persistent_dial_count(&self) -> usize {
        self.entries.len()
    }

    /// Snapshots the TCP and Unix socket binds currently managed by this pen's persistent
    /// dials so [`DaemonInner::validate_pen_config_candidate`] can subtract ONLY this pen's
    /// own currently-managed persistent dials when computing the effective baseline
    /// [`DialGuard`] and `claimed_dial_tcp_binds`.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) async fn current_persistent_bind_snapshot(&self) -> (Vec<SocketAddr>, Vec<PathBuf>) {
        let managed = self.managed.lock().await;
        let mut tcp_binds = Vec::new();
        let mut unix_binds = Vec::new();
        for handle in managed.values() {
            match &handle.spec.bind {
                DialBindTarget::Tcp(addr) => tcp_binds.push(*addr),
                DialBindTarget::Unix(path) => unix_binds.push(path.clone()),
            }
        }
        (tcp_binds, unix_binds)
    }

    /// Reconciles this pen's persistent dials against `<state_dir>/pens/<gid>/dials.json`.
    ///
    /// Fails closed WITHOUT modifying currently running dials if `dials.json` fails strict
    /// `0600 | O_NOFOLLOW` I/O, JSON parsing, or validation.
    pub(super) async fn reconcile_from_disk(
        self: &Arc<Self>,
        inner: &Arc<DaemonInner>,
    ) -> anyhow::Result<()> {
        let dials_path = default_dials_file_path(&inner.config.state_dir, &self.group_id);
        let own_pk = self.own_device_pubkey;
        let dial_guard = self.dial_guard.clone();

        let desired = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<ValidatedDialSpec>> {
            match LocalDialsFile::load_from_file_optional(&dials_path)? {
                None => Ok(Vec::new()),
                Some(file) => file.validate_entries(&own_pk, &dial_guard),
            }
        })
        .await
        .map_err(|err| anyhow::anyhow!("dials.json load task panicked: {err}"))??;

        self.reconcile_specs(desired, inner).await
    }

    /// Atomically reconciles managed persistent dials against a validated desired spec list.
    async fn reconcile_specs(
        self: &Arc<Self>,
        desired: Vec<ValidatedDialSpec>,
        inner: &Arc<DaemonInner>,
    ) -> anyhow::Result<()> {
        let mut managed = self.managed.lock().await;

        let desired_map: HashMap<String, ValidatedDialSpec> = desired
            .into_iter()
            .map(|spec| (spec.name.clone(), spec))
            .collect();

        // 1. Identify removed or modified dials and tear them down FIRST so their TCP/UDS
        //    guards and global permits are released cleanly before spawning replacements.
        let to_stop_names: Vec<String> = managed
            .iter()
            .filter(|(name, handle)| match desired_map.get(*name) {
                None => true,
                Some(next_spec) => handle.spec != *next_spec,
            })
            .map(|(name, _)| name.clone())
            .collect();

        let mut stopped_handles = Vec::with_capacity(to_stop_names.len());
        for name in to_stop_names {
            if let Some(handle) = managed.remove(&name) {
                *handle.stop_reason.lock().expect("stop_reason poisoned") = Some("removed");
                handle.cancel.cancel();
                stopped_handles.push((name, handle));
            }
        }
        for (name, mut handle) in stopped_handles {
            if tokio::time::timeout(Duration::from_secs(3), &mut handle.task)
                .await
                .is_err()
            {
                handle.task.abort();
                let _ = handle.task.await;
            }
            self.entries.remove(&name);
        }

        // 2. Spawn newly added or modified dials, awaiting each dial's initial bind/reserve
        //    barrier so `DialGuard` holds all dial UDS paths & TCP ports BEFORE HostdServer
        //    starts/reloads (`RT-5`) and before `ReloadDials` IPC returns!
        let mut spawn_specs: Vec<ValidatedDialSpec> = desired_map
            .into_values()
            .filter(|spec| !managed.contains_key(&spec.name))
            .collect();
        spawn_specs.sort_by(|a, b| a.name.cmp(&b.name));

        let mut global_cap_hit = false;
        for spec in spawn_specs {
            let Ok(global_slot) = Arc::clone(&inner.persistent_dial_slots).try_acquire_owned()
            else {
                warn!(
                    pen = %self.pen_slug,
                    dial = %spec.name,
                    limit = MAX_PERSISTENT_DIALS_TOTAL,
                    "global persistent dial limit reached; refusing additional persistent dial"
                );
                global_cap_hit = true;
                continue;
            };

            let dial_cancel = self.pen_cancel.child_token();
            let stop_reason = Arc::new(std::sync::Mutex::new(None));
            let (ready_tx, ready_rx) = oneshot::channel();

            let initial_entry = DialListEntry {
                pen_slug: self.pen_slug.clone(),
                group_id: self.group_id.to_hex(),
                name: spec.name.clone(),
                service: spec.service.clone(),
                peer_id: spec.peer_id_hex.clone(),
                bind: spec.bind.display_string(),
                state: "idle".to_owned(),
                last_error_reason: None,
                persistent: true,
                http_mode: spec.http_mode,
                allow_relay: spec.allow_relay,
            };
            self.entries.insert(spec.name.clone(), initial_entry);

            let task = tokio::spawn(run_managed_dial(ManagedDialContext {
                spec: spec.clone(),
                pen_slug: self.pen_slug.clone(),
                group_id: self.group_id,
                endpoint: Arc::clone(&self.endpoint),
                routes: Arc::clone(&self.routes),
                routes_version: self.routes_version.clone(),
                routes_rx: self.routes_version.subscribe(),
                pen_cancel: self.pen_cancel.clone(),
                inner: Arc::clone(inner),
                dial_guard: self.dial_guard.clone(),
                event_bus: self.event_bus.clone(),
                allow_insecure_http: self.allow_insecure_http,
                timings: self.timings,
                entries: Arc::clone(&self.entries),
                cancel: dial_cancel.clone(),
                stop_reason: Arc::clone(&stop_reason),
                _global_slot: global_slot,
                ready_tx: Some(ready_tx),
            }));

            let _ = tokio::time::timeout(Duration::from_secs(3), ready_rx).await;

            managed.insert(
                spec.name.clone(),
                ManagedDialHandle {
                    spec,
                    cancel: dial_cancel,
                    stop_reason,
                    task,
                },
            );
        }

        if global_cap_hit {
            bail!(
                "global persistent dial cap ({MAX_PERSISTENT_DIALS_TOTAL}) exceeded across pens"
            );
        }
        Ok(())
    }

    /// Stops all managed persistent dials cleanly (closing active streams, dropping cached
    /// QUIC connections, unlinking bound UDS sockets, releasing `DialGuard` entries, and
    /// emitting terminal `DialStateChanged { state: "stopped", reason }`).
    pub(super) async fn shutdown(&self, reason: Option<&'static str>) {
        let handles: Vec<(String, ManagedDialHandle)> = {
            let mut managed = self.managed.lock().await;
            managed.drain().collect()
        };
        for (_, handle) in &handles {
            *handle.stop_reason.lock().expect("stop_reason poisoned") = reason;
            handle.cancel.cancel();
        }
        for (name, mut handle) in handles {
            if tokio::time::timeout(Duration::from_secs(3), &mut handle.task)
                .await
                .is_err()
            {
                handle.task.abort();
                let _ = handle.task.await;
            }
            self.entries.remove(&name);
        }
    }
}

struct ManagedDialContext {
    spec: ValidatedDialSpec,
    pen_slug: String,
    group_id: GroupId,
    endpoint: Arc<ManagedPenEndpoint>,
    routes: Arc<RwLock<LivePenRouteTable>>,
    routes_version: watch::Sender<u64>,
    routes_rx: watch::Receiver<u64>,
    pen_cancel: CancellationToken,
    inner: Arc<DaemonInner>,
    #[cfg_attr(not(unix), allow(dead_code))]
    dial_guard: DialGuard,
    event_bus: DaemonEventBus,
    allow_insecure_http: bool,
    timings: DialSupervisorTimings,
    entries: Arc<DashMap<String, DialListEntry>>,
    cancel: CancellationToken,
    stop_reason: Arc<std::sync::Mutex<Option<&'static str>>>,
    _global_slot: OwnedSemaphorePermit,
    ready_tx: Option<oneshot::Sender<()>>,
}

#[derive(Debug)]
enum PeerAuthorityStatus {
    ActiveHost {
        peer_addr: PeerEndpointAddr,
        gossip_cbor: Vec<Vec<u8>>,
    },
    PeerRevoked,
    PeerNotHost,
}

struct DialConnPool {
    conn: Option<Arc<StreamClientConnection>>,
    conn_gen: u64,
    active_streams: usize,
    last_idle_since: Option<Instant>,
    consecutive_failures: u32,
    next_retry_after: Option<Instant>,
    streams_cancel: CancellationToken,
}

impl DialConnPool {
    fn new() -> Self {
        Self {
            conn: None,
            conn_gen: 0,
            active_streams: 0,
            last_idle_since: None,
            consecutive_failures: 0,
            next_retry_after: None,
            streams_cancel: CancellationToken::new(),
        }
    }
}

/// Shared runtime state between the dial accept loop and per-client handler tasks.
struct DialSharedState {
    spec: ValidatedDialSpec,
    pen_slug: String,
    group_id: GroupId,
    endpoint: Arc<ManagedPenEndpoint>,
    routes: Arc<RwLock<LivePenRouteTable>>,
    routes_version: watch::Sender<u64>,
    pen_cancel: CancellationToken,
    inner: Arc<DaemonInner>,
    event_bus: DaemonEventBus,
    allow_insecure_http: bool,
    timings: DialSupervisorTimings,
    entries: Arc<DashMap<String, DialListEntry>>,
    pool: Mutex<DialConnPool>,
    connect_lock: Mutex<()>,
    damper: std::sync::Mutex<DialEventDamper>,
    sleep_detector: std::sync::Mutex<SleepWakeDetector>,
    state_notify: tokio::sync::Notify,
}

impl DialSharedState {
    fn evaluate_peer_authority(&self) -> PeerAuthorityStatus {
        let (is_member, is_host, relays, route_direct, gossip) = {
            let tbl = self.routes.read().expect("route table lock poisoned");
            (
                tbl.active_members.contains(&self.spec.peer_id),
                tbl.active_hosts.contains(&self.spec.peer_id),
                tbl.allowed_relay_urls.clone(),
                tbl.direct_addrs
                    .get(&self.spec.peer_id)
                    .cloned()
                    .unwrap_or_default(),
                tbl.recent_gossip_cbor.clone(),
            )
        };
        if !is_member {
            return PeerAuthorityStatus::PeerRevoked;
        }
        if !is_host {
            return PeerAuthorityStatus::PeerNotHost;
        }

        let hint_direct = self
            .inner
            .direct_hints
            .read()
            .expect("direct_hints lock poisoned")
            .get(&self.group_id)
            .and_then(|m| m.get(&self.spec.peer_id))
            .cloned()
            .unwrap_or_default();

        let mut peer_addr = PeerEndpointAddr::new(*self.spec.peer_id.as_bytes());
        let mut seen_addrs = Vec::new();
        for addr in route_direct.into_iter().chain(hint_direct) {
            if !seen_addrs.contains(&addr) {
                seen_addrs.push(addr);
                peer_addr = peer_addr.with_direct_addr(addr);
            }
        }
        for relay in relays {
            if validate_control_plane_url("relay", &relay, self.allow_insecure_http).is_ok() {
                peer_addr = peer_addr.with_relay_url(relay);
            }
        }

        PeerAuthorityStatus::ActiveHost {
            peer_addr,
            gossip_cbor: gossip,
        }
    }

    fn set_state(&self, state: &str, reason: Option<&str>) {
        if let Some(mut entry) = self.entries.get_mut(&self.spec.name) {
            entry.state = state.to_owned();
            entry.last_error_reason = reason.map(ToOwned::to_owned);
        }

        let maybe_emit = {
            let mut damper = self.damper.lock().expect("damper poisoned");
            damper.record(state, reason, Instant::now())
        };
        if let Some((emit_state, emit_reason)) = maybe_emit {
            self.publish_event(emit_state, emit_reason);
        } else {
            self.state_notify.notify_one();
        }
    }

    fn flush_damper_if_due(&self) {
        let maybe_emit = {
            let mut damper = self.damper.lock().expect("damper poisoned");
            damper.flush_if_due(Instant::now())
        };
        if let Some((emit_state, emit_reason)) = maybe_emit {
            self.publish_event(emit_state, emit_reason);
        }
    }

    fn next_damper_deadline(&self) -> Option<Instant> {
        self.damper
            .lock()
            .expect("damper poisoned")
            .next_flush_deadline()
    }

    fn publish_event(&self, state: String, reason: Option<String>) {
        self.event_bus.publish(DaemonEvent::DialStateChanged {
            pen: self.pen_slug.clone(),
            group_id: self.group_id.to_hex(),
            name: self.spec.name.clone(),
            service: self.spec.service.clone(),
            peer_id: self.spec.peer_id_hex.clone(),
            state,
            reason,
        });
    }

    async fn check_sleep_wake_and_notify_network(&self) {
        let jumped = self
            .sleep_detector
            .lock()
            .expect("sleep_detector poisoned")
            .check_jumped(Instant::now(), SystemTime::now());
        if jumped {
            info!(
                pen = %self.pen_slug,
                dial = %self.spec.name,
                "detected wall-clock jump > 15s (sleep/wake); notifying endpoint network_change"
            );
            self.endpoint.endpoint().network_change().await;
            let mut pool = self.pool.lock().await;
            if pool.active_streams == 0
                && let Some(stale) = pool.conn.take()
            {
                stale.close(b"network change after sleep/wake");
            }
        }
    }

    /// Immediately cancels all active streams for this dial, drops any cached QUIC connection,
    /// and transitions to `"denied"` (`peer_revoked` | `peer_not_host`).
    async fn enforce_layer0_denied(&self, reason: &'static str) {
        let old_conn = {
            let mut pool = self.pool.lock().await;
            let prev_cancel = std::mem::replace(&mut pool.streams_cancel, CancellationToken::new());
            prev_cancel.cancel();
            pool.consecutive_failures = 0;
            pool.next_retry_after = None;
            pool.last_idle_since = None;
            pool.conn.take()
        };
        if let Some(c) = old_conn {
            c.close(reason.as_bytes());
        }
        self.set_state("denied", Some(reason));
    }

    fn compute_backoff(&self, failures: u32) -> Duration {
        let exp = failures.saturating_sub(1).min(5);
        let mult = 1u32 << exp;
        self.timings
            .backoff_initial
            .saturating_mul(mult)
            .min(self.timings.backoff_max)
    }

    /// Resolves as soon as the target peer is revoked or demoted (`is_host=false`) in the live
    /// Layer-0 route table, used to abort in-flight `connect()` / `open_bi()` calls immediately
    /// (`Sec P0-3`).
    async fn wait_for_peer_authority_revoked(
        &self,
        routes_rx: &mut watch::Receiver<u64>,
    ) -> &'static str {
        loop {
            match self.evaluate_peer_authority() {
                PeerAuthorityStatus::PeerRevoked => return "peer_revoked",
                PeerAuthorityStatus::PeerNotHost => return "peer_not_host",
                PeerAuthorityStatus::ActiveHost { .. } => {}
            }
            if routes_rx.changed().await.is_err() {
                return "peer_revoked";
            }
        }
    }

    /// Acquires or lazily connects the cached `StreamClientConnection` and opens one bound
    /// `ALPN_STREAM` bi-stream, implementing `RT-2` (uniform `Denied` does NOT kill cached conn
    /// or wedge dial), `RT-6` (1 transparent reconnect on transport error + exponential backoff
    /// on repeated failures), and `Sec P0-3` (in-flight `connect()` revocation TOCTOU protection).
    async fn open_lazy_stream(
        self: &Arc<Self>,
        dial_cancel: &CancellationToken,
    ) -> Result<
        (
            iroh::endpoint::SendStream,
            iroh::endpoint::RecvStream,
            ActiveDialStreamGuard,
            CancellationToken,
            CancellationToken,
        ),
        (),
    > {
        let mut routes_rx = self.routes_version.subscribe();

        // 1. Always verify Layer-0 authority BEFORE touching the network (`RT-2`).
        let (_peer_addr, gossip_cbor) = match self.evaluate_peer_authority() {
            PeerAuthorityStatus::ActiveHost {
                peer_addr,
                gossip_cbor,
            } => (peer_addr, gossip_cbor),
            PeerAuthorityStatus::PeerRevoked => {
                self.enforce_layer0_denied("peer_revoked").await;
                return Err(());
            }
            PeerAuthorityStatus::PeerNotHost => {
                self.enforce_layer0_denied("peer_not_host").await;
                return Err(());
            }
        };

        self.check_sleep_wake_and_notify_network().await;

        let Ok(preamble) = build_stream_bind_preamble(&self.spec.service, &gossip_cbor) else {
            return Err(());
        };

        // 2. Fast path: try an already-cached healthy QUIC connection first.
        //    If a cached conn already closed (clean peer restart), evict it immediately and
        //    mark `had_cached_conn = true` so we perform 1 transparent reconnect without waiting
        //    for backoff or the 5 s housekeeping tick (`PERF-005`).
        let mut had_cached_conn = false;
        let cached = {
            let mut pool = self.pool.lock().await;
            match pool.conn.as_ref() {
                Some(c)
                    if !c.direct_loss_token().is_cancelled()
                        && c.connection().close_reason().is_none() =>
                {
                    Some((Arc::clone(c), pool.conn_gen, pool.streams_cancel.clone()))
                }
                Some(_) => {
                    let _ = pool.conn.take();
                    pool.conn_gen = pool.conn_gen.wrapping_add(1);
                    pool.last_idle_since = None;
                    had_cached_conn = true;
                    None
                }
                None => None,
            }
        };

        if let Some((conn, conn_gen, streams_cancel)) = cached {
            had_cached_conn = true;
            let open_res = tokio::select! {
                biased;
                _ = dial_cancel.cancelled() => return Err(()),
                _ = self.pen_cancel.cancelled() => return Err(()),
                _ = streams_cancel.cancelled() => return Err(()),
                reason = self.wait_for_peer_authority_revoked(&mut routes_rx) => {
                    self.enforce_layer0_denied(reason).await;
                    return Err(());
                }
                res = conn.open_bound_stream_typed(&preamble) => res,
            };
            match open_res {
                Ok((mut send, mut recv)) => {
                    let Some(guard) = self
                        .enter_active_stream_if_authorized(dial_cancel, &streams_cancel)
                        .await
                    else {
                        let _ = send.reset(iroh::endpoint::VarInt::from_u32(1));
                        let _ = recv.stop(iroh::endpoint::VarInt::from_u32(1));
                        return Err(());
                    };
                    self.set_state("connected", None);
                    return Ok((send, recv, guard, conn.direct_loss_token(), streams_cancel));
                }
                Err(StreamOpenError::Denied(_)) => {
                    // `RT-2`: uniform Denied does NOT drop cached QUIC conn or wedge the dial!
                    self.set_state("connected", Some("stream_denied"));
                    return Err(());
                }
                Err(StreamOpenError::DirectLoss(_)) => {
                    self.drop_cached_conn_if_gen(conn_gen, b"direct path lost")
                        .await;
                    self.set_state("reconnecting", Some("direct_loss"));
                }
                Err(StreamOpenError::Transport(_)) => {
                    self.drop_cached_conn_if_gen(conn_gen, b"transport error")
                        .await;
                    self.set_state("reconnecting", Some("remote_closed"));
                }
            }
        }

        // 3. Connect path (serialized via `connect_lock` to prevent reconnect stampedes):
        //    - If we just dropped a dead cached conn (`had_cached_conn == true`), perform 1
        //      immediate transparent reconnect (`RT-6`).
        //    - If we are in repeated-failure backoff (`!had_cached_conn` and `next_retry_after`
        //      is still in the future), fail fast without hammering QUIC handshakes.
        let _connect_guard = self.connect_lock.lock().await;

        // Re-check Layer-0 authority and whether a concurrent request already reconnected!
        let (peer_addr, gossip_cbor) = match self.evaluate_peer_authority() {
            PeerAuthorityStatus::ActiveHost {
                peer_addr,
                gossip_cbor,
            } => (peer_addr, gossip_cbor),
            PeerAuthorityStatus::PeerRevoked => {
                self.enforce_layer0_denied("peer_revoked").await;
                return Err(());
            }
            PeerAuthorityStatus::PeerNotHost => {
                self.enforce_layer0_denied("peer_not_host").await;
                return Err(());
            }
        };
        let Ok(preamble) = build_stream_bind_preamble(&self.spec.service, &gossip_cbor) else {
            return Err(());
        };

        let existing_or_backoff = {
            let pool = self.pool.lock().await;
            if let Some(ref c) = pool.conn
                && !c.direct_loss_token().is_cancelled()
                && c.connection().close_reason().is_none()
            {
                Ok(Some((Arc::clone(c), pool.conn_gen, pool.streams_cancel.clone())))
            } else if !had_cached_conn
                && let Some(next_at) = pool.next_retry_after
                && Instant::now() < next_at
            {
                Err(())
            } else {
                Ok(None)
            }
        };

        let (conn, conn_gen, streams_cancel) = match existing_or_backoff {
            Err(()) => return Err(()),
            Ok(Some(fresh)) => fresh,
            Ok(None) => {
                let connect_fut = async {
                    match self.timings.connect_timeout {
                        Some(timeout) => {
                            StreamClientConnection::connect_typed_with_timeout(
                                &self.endpoint,
                                &peer_addr,
                                self.spec.allow_relay,
                                timeout,
                            )
                            .await
                        }
                        None => {
                            StreamClientConnection::connect_typed(
                                &self.endpoint,
                                &peer_addr,
                                self.spec.allow_relay,
                            )
                            .await
                        }
                    }
                };
                let connect_res = tokio::select! {
                    biased;
                    _ = dial_cancel.cancelled() => return Err(()),
                    _ = self.pen_cancel.cancelled() => return Err(()),
                    reason = self.wait_for_peer_authority_revoked(&mut routes_rx) => {
                        self.enforce_layer0_denied(reason).await;
                        return Err(());
                    }
                    res = connect_fut => res,
                };
                match connect_res {
                    Ok(new_conn) => {
                        let new_conn = Arc::new(new_conn);
                        let mut pool = self.pool.lock().await;
                        // Sec P0-3: re-verify pen cancel and Layer-0 peer authority strictly under
                        // `pool.lock().await` BEFORE caching `new_conn` or returning it!
                        if dial_cancel.is_cancelled() || self.pen_cancel.is_cancelled() {
                            drop(pool);
                            new_conn.close(b"dial_cancelled");
                            return Err(());
                        }
                        match self.evaluate_peer_authority() {
                            PeerAuthorityStatus::ActiveHost { .. } => {}
                            PeerAuthorityStatus::PeerRevoked => {
                                drop(pool);
                                new_conn.close(b"peer_revoked");
                                self.enforce_layer0_denied("peer_revoked").await;
                                return Err(());
                            }
                            PeerAuthorityStatus::PeerNotHost => {
                                drop(pool);
                                new_conn.close(b"peer_not_host");
                                self.enforce_layer0_denied("peer_not_host").await;
                                return Err(());
                            }
                        }
                        pool.conn_gen = pool.conn_gen.wrapping_add(1);
                        let conn_gen = pool.conn_gen;
                        pool.conn = Some(Arc::clone(&new_conn));
                        pool.consecutive_failures = 0;
                        pool.next_retry_after = None;
                        pool.last_idle_since = Some(Instant::now());
                        (new_conn, conn_gen, pool.streams_cancel.clone())
                    }
                    Err(err) => {
                        let reason = err.dial_error_reason();
                        let mut pool = self.pool.lock().await;
                        pool.consecutive_failures = pool.consecutive_failures.saturating_add(1);
                        let backoff = self.compute_backoff(pool.consecutive_failures);
                        pool.next_retry_after = Some(Instant::now() + backoff);
                        drop(pool);
                        debug!(
                            pen = %self.pen_slug,
                            dial = %self.spec.name,
                            reason,
                            ?backoff,
                            %err,
                            "lazy ALPN_STREAM connect failed; entering exponential backoff"
                        );
                        self.set_state("reconnecting", Some(reason));
                        return Err(());
                    }
                }
            }
        };

        // Open bound stream on the newly connected QUIC connection.
        let open_res = tokio::select! {
            biased;
            _ = dial_cancel.cancelled() => return Err(()),
            _ = self.pen_cancel.cancelled() => return Err(()),
            _ = streams_cancel.cancelled() => return Err(()),
            reason = self.wait_for_peer_authority_revoked(&mut routes_rx) => {
                self.enforce_layer0_denied(reason).await;
                return Err(());
            }
            res = conn.open_bound_stream_typed(&preamble) => res,
        };
        match open_res {
            Ok((mut send, mut recv)) => {
                let Some(guard) = self
                    .enter_active_stream_if_authorized(dial_cancel, &streams_cancel)
                    .await
                else {
                    let _ = send.reset(iroh::endpoint::VarInt::from_u32(1));
                    let _ = recv.stop(iroh::endpoint::VarInt::from_u32(1));
                    return Err(());
                };
                self.set_state("connected", None);
                Ok((send, recv, guard, conn.direct_loss_token(), streams_cancel))
            }
            Err(StreamOpenError::Denied(_)) => {
                // `RT-2`: keep the fresh QUIC conn cached; do NOT drop it or wedge the dial!
                self.set_state("connected", Some("stream_denied"));
                Err(())
            }
            Err(StreamOpenError::DirectLoss(_)) => {
                self.drop_cached_conn_if_gen(conn_gen, b"direct path lost")
                    .await;
                self.record_transport_failure("direct_loss").await;
                Err(())
            }
            Err(StreamOpenError::Transport(_)) => {
                self.drop_cached_conn_if_gen(conn_gen, b"stream open transport error")
                    .await;
                self.record_transport_failure("remote_closed").await;
                Err(())
            }
        }
    }

    async fn drop_cached_conn_if_gen(&self, expected_gen: u64, close_reason: &[u8]) {
        let dropped = {
            let mut pool = self.pool.lock().await;
            if pool.conn_gen == expected_gen {
                pool.conn.take()
            } else {
                None
            }
        };
        if let Some(c) = dropped {
            c.close(close_reason);
        }
    }

    async fn record_transport_failure(&self, reason: &'static str) {
        let mut pool = self.pool.lock().await;
        pool.consecutive_failures = pool.consecutive_failures.saturating_add(1);
        let backoff = self.compute_backoff(pool.consecutive_failures);
        pool.next_retry_after = Some(Instant::now() + backoff);
        drop(pool);
        self.set_state("reconnecting", Some(reason));
    }

    /// Verifies Layer-0 authority and cancellation tokens under `pool.lock().await` before
    /// incrementing `active_streams` and returning an [`ActiveDialStreamGuard`] (`Sec P0-3`).
    async fn enter_active_stream_if_authorized(
        self: &Arc<Self>,
        dial_cancel: &CancellationToken,
        streams_cancel: &CancellationToken,
    ) -> Option<ActiveDialStreamGuard> {
        let denied_reason = {
            let mut pool = self.pool.lock().await;
            if dial_cancel.is_cancelled()
                || self.pen_cancel.is_cancelled()
                || streams_cancel.is_cancelled()
            {
                return None;
            }
            match self.evaluate_peer_authority() {
                PeerAuthorityStatus::ActiveHost { .. } => {
                    pool.active_streams = pool.active_streams.saturating_add(1);
                    pool.last_idle_since = None;
                    return Some(ActiveDialStreamGuard {
                        shared: Arc::clone(self),
                    });
                }
                PeerAuthorityStatus::PeerRevoked => "peer_revoked",
                PeerAuthorityStatus::PeerNotHost => "peer_not_host",
            }
        };
        self.enforce_layer0_denied(denied_reason).await;
        None
    }
}

struct ActiveDialStreamGuard {
    shared: Arc<DialSharedState>,
}

impl Drop for ActiveDialStreamGuard {
    fn drop(&mut self) {
        let shared = Arc::clone(&self.shared);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let mut pool = shared.pool.lock().await;
                pool.active_streams = pool.active_streams.saturating_sub(1);
                if pool.active_streams == 0 {
                    pool.last_idle_since = Some(Instant::now());
                }
            });
        }
    }
}

enum BoundDialListener {
    Tcp {
        listener: TcpListener,
        bound_addr: SocketAddr,
    },
    #[cfg(unix)]
    Unix {
        listener: tokio::net::UnixListener,
        expected_uid: u32,
        _unlink_guard: HardenedUnixSocketGuard,
    },
}

async fn run_managed_dial(mut ctx: ManagedDialContext) {
    let shared = Arc::new(DialSharedState {
        spec: ctx.spec.clone(),
        pen_slug: ctx.pen_slug.clone(),
        group_id: ctx.group_id,
        endpoint: Arc::clone(&ctx.endpoint),
        routes: Arc::clone(&ctx.routes),
        routes_version: ctx.routes_version.clone(),
        pen_cancel: ctx.pen_cancel.clone(),
        inner: Arc::clone(&ctx.inner),
        event_bus: ctx.event_bus.clone(),
        allow_insecure_http: ctx.allow_insecure_http,
        timings: ctx.timings,
        entries: Arc::clone(&ctx.entries),
        pool: Mutex::new(DialConnPool::new()),
        connect_lock: Mutex::new(()),
        damper: std::sync::Mutex::new(DialEventDamper::new(ctx.timings.event_min_interval)),
        sleep_detector: std::sync::Mutex::new(SleepWakeDetector::default()),
        state_notify: tokio::sync::Notify::new(),
    });

    // Reserve DialGuard entries BEFORE attempting local bind and BEFORE signalling ready_tx
    // so HostdServer cannot start or reload targeting this dial's TCP port or UDS path (`RT-5`)!
    let mut tcp_guard: Option<ClaimedDialTcpGuard> = None;
    #[cfg(unix)]
    let mut unix_guard: Option<ForbiddenUnixPathGuard> = None;

    // Phase 1: Permanent local bind with isolated per-dial `bind_error` + 30s retry (`RT-7`).
    let bound_listener = loop {
        if ctx.cancel.is_cancelled() {
            if let Some(tx) = ctx.ready_tx.take() {
                let _ = tx.send(());
            }
            finalize_stopped_dial(&shared, &ctx.stop_reason).await;
            return;
        }

        let bind_res: anyhow::Result<BoundDialListener> = match &ctx.spec.bind {
            DialBindTarget::Tcp(addr) => {
                let claim_res = if tcp_guard.is_none() {
                    match ClaimedDialTcpGuard::try_claim(Arc::clone(&ctx.inner), *addr) {
                        Ok(g) => {
                            tcp_guard = Some(g);
                            Ok(())
                        }
                        Err(err) => Err(err),
                    }
                } else {
                    Ok(())
                };
                match claim_res {
                    Err(err) => Err(err),
                    Ok(()) => match TcpListener::bind(*addr).await {
                        Ok(listener) => {
                            let bound_addr = listener.local_addr().unwrap_or(*addr);
                            Ok(BoundDialListener::Tcp {
                                listener,
                                bound_addr,
                            })
                        }
                        Err(err) => Err(err.into()),
                    },
                }
            }
            DialBindTarget::Unix(path) => {
                #[cfg(unix)]
                {
                    let claim_res = if unix_guard.is_none() {
                        match ctx
                            .dial_guard
                            .check_unix_socket_path_static(path)
                            .map_err(anyhow::Error::from)
                            .and_then(|()| {
                                ctx.dial_guard
                                    .try_register_forbidden_unix_path(path.clone())
                                    .map_err(anyhow::Error::from)
                            }) {
                            Ok(g) => {
                                unix_guard = Some(g);
                                Ok(())
                            }
                            Err(err) => Err(err),
                        }
                    } else {
                        Ok(())
                    };
                    match claim_res {
                        Err(err) => Err(err),
                        Ok(()) => {
                            let path_clone = path.clone();
                            let dg_clone = ctx.dial_guard.clone();
                            match tokio::task::spawn_blocking(move || {
                                bind_hardened_stream_unix_listener_pre_registered(
                                    &path_clone,
                                    &dg_clone,
                                )
                            })
                            .await
                            {
                                Ok(Ok((listener, expected_uid, unlink_guard))) => {
                                    Ok(BoundDialListener::Unix {
                                        listener,
                                        expected_uid,
                                        _unlink_guard: unlink_guard,
                                    })
                                }
                                Ok(Err(err)) => Err(err),
                                Err(err) => Err(anyhow::anyhow!("unix bind task panicked: {err}")),
                            }
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = path;
                    Err(anyhow::anyhow!(
                        "Unix domain socket dial binds are not supported on this platform"
                    ))
                }
            }
        };

        match bind_res {
            Ok(listener) => {
                match shared.evaluate_peer_authority() {
                    PeerAuthorityStatus::ActiveHost { .. } => shared.set_state("idle", None),
                    PeerAuthorityStatus::PeerRevoked => {
                        shared.set_state("denied", Some("peer_revoked"))
                    }
                    PeerAuthorityStatus::PeerNotHost => {
                        shared.set_state("denied", Some("peer_not_host"))
                    }
                }
                if let Some(tx) = ctx.ready_tx.take() {
                    let _ = tx.send(());
                }
                info!(
                    pen = %ctx.pen_slug,
                    dial = %ctx.spec.name,
                    service = %ctx.spec.service,
                    bind = %ctx.spec.bind.display_string(),
                    "bound persistent ALPN_STREAM dial listener (lazy connect)"
                );
                break listener;
            }
            Err(err) => {
                warn!(
                    pen = %ctx.pen_slug,
                    dial = %ctx.spec.name,
                    bind = %ctx.spec.bind.display_string(),
                    %err,
                    "persistent dial bind failed; isolating into bind_error and retrying in 30s"
                );
                shared.set_state("bind_error", Some("bind_error"));
                if let Some(tx) = ctx.ready_tx.take() {
                    let _ = tx.send(());
                }
                let retry_sleep = tokio::time::sleep(ctx.timings.bind_error_retry_interval);
                tokio::pin!(retry_sleep);
                loop {
                    let flush_deadline = shared.next_damper_deadline();
                    tokio::select! {
                        biased;
                        _ = ctx.cancel.cancelled() => {
                            finalize_stopped_dial(&shared, &ctx.stop_reason).await;
                            drop(tcp_guard);
                            #[cfg(unix)]
                            drop(unix_guard);
                            return;
                        }
                        _ = &mut retry_sleep => break,
                        _ = async {
                            match flush_deadline {
                                Some(deadline) => tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await,
                                None => std::future::pending().await,
                            }
                        } => {
                            shared.flush_damper_if_due();
                        }
                    }
                }
            }
        }
    };

    // Phase 2: Permanent local accept loop + Layer-0 routes watcher + idle conn reaper + damper flusher.
    let conn_sem = Arc::new(Semaphore::new(MAX_LOCAL_STREAM_FORWARD_CONNS));
    let mut next_permit: Option<OwnedSemaphorePermit> = None;
    let mut active_conns: JoinSet<()> = JoinSet::new();
    let mut housekeeping = tokio::time::interval(ctx.timings.housekeeping_tick);
    housekeeping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    housekeeping.tick().await;

    loop {
        let flush_deadline = shared.next_damper_deadline();
        tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => break,
            Some(_) = active_conns.join_next(), if !active_conns.is_empty() => {}
            routes_changed = ctx.routes_rx.changed() => {
                if routes_changed.is_err() {
                    break;
                }
                match shared.evaluate_peer_authority() {
                    PeerAuthorityStatus::PeerRevoked => {
                        shared.enforce_layer0_denied("peer_revoked").await;
                    }
                    PeerAuthorityStatus::PeerNotHost => {
                        shared.enforce_layer0_denied("peer_not_host").await;
                    }
                    PeerAuthorityStatus::ActiveHost { .. } => {
                        {
                            let mut pool = shared.pool.lock().await;
                            pool.consecutive_failures = 0;
                            pool.next_retry_after = None;
                        }
                        let was_denied = shared
                            .entries
                            .get(&shared.spec.name)
                            .is_some_and(|e| e.state == "denied");
                        if was_denied {
                            shared.set_state("idle", None);
                        }
                    }
                }
            }
            _ = shared.state_notify.notified() => {
                shared.flush_damper_if_due();
            }
            _ = async {
                match flush_deadline {
                    Some(deadline) => tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await,
                    None => std::future::pending().await,
                }
            } => {
                shared.flush_damper_if_due();
            }
            _ = housekeeping.tick() => {
                shared.flush_damper_if_due();
                shared.check_sleep_wake_and_notify_network().await;

                let idle_action = {
                    let mut pool = shared.pool.lock().await;
                    if let Some(ref c) = pool.conn {
                        if c.direct_loss_token().is_cancelled()
                            || c.connection().close_reason().is_some()
                        {
                            let dead = pool.conn.take();
                            Some((dead, false))
                        } else if pool.active_streams == 0
                            && pool
                                .last_idle_since
                                .is_some_and(|since| since.elapsed() >= shared.timings.idle_conn_close_after)
                        {
                            let idle = pool.conn.take();
                            pool.last_idle_since = None;
                            Some((idle, true))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };
                if let Some((Some(conn), was_idle_close)) = idle_action {
                    if was_idle_close {
                        conn.close(b"dial idle timeout");
                    }
                    let is_denied = shared
                        .entries
                        .get(&shared.spec.name)
                        .is_some_and(|e| e.state == "denied");
                    if !is_denied {
                        shared.set_state("idle", None);
                    }
                }
            }
            permit = Arc::clone(&conn_sem).acquire_owned(), if next_permit.is_none() => {
                match permit {
                    Ok(p) => next_permit = Some(p),
                    Err(_) => break,
                }
            }
            accepted = accept_local_dial_client(&bound_listener), if next_permit.is_some() => {
                match accepted {
                    Ok(client) => {
                        let permit = next_permit.take().expect("guarded by is_some()");
                        let shared_c = Arc::clone(&shared);
                        let dial_cancel = ctx.cancel.clone();
                        active_conns.spawn(async move {
                            let _permit = permit;
                            handle_persistent_dial_client(client, shared_c, dial_cancel).await;
                        });
                    }
                    Err(err) => {
                        debug!(dial = %shared.spec.name, %err, "persistent dial local accept error");
                    }
                }
            }
        }
    }

    drop(next_permit);

    // Teardown: kill all active streams, close cached QUIC connection, drop local listener +
    // unlink guard, emit terminal `DialStateChanged { state: "stopped", reason }`, then release
    // `DialGuard` TCP/UDS reservations.
    {
        let mut pool = shared.pool.lock().await;
        pool.streams_cancel.cancel();
        if let Some(conn) = pool.conn.take() {
            conn.close(b"persistent dial stopped");
        }
    }
    active_conns.shutdown().await;
    drop(bound_listener);
    finalize_stopped_dial(&shared, &ctx.stop_reason).await;
    drop(tcp_guard);
    #[cfg(unix)]
    drop(unix_guard);
}

async fn finalize_stopped_dial(
    shared: &Arc<DialSharedState>,
    stop_reason: &Arc<std::sync::Mutex<Option<&'static str>>>,
) {
    let reason = *stop_reason.lock().unwrap_or_else(|e| e.into_inner());
    shared.set_state("stopped", reason);
}

enum AcceptedLocalClient {
    Tcp {
        stream: tokio::net::TcpStream,
        peer_addr: SocketAddr,
        bound_addr: SocketAddr,
    },
    #[cfg(unix)]
    Unix {
        stream: tokio::net::UnixStream,
        expected_uid: u32,
    },
}

async fn accept_local_dial_client(
    listener: &BoundDialListener,
) -> std::io::Result<AcceptedLocalClient> {
    match listener {
        BoundDialListener::Tcp {
            listener,
            bound_addr,
        } => {
            let (stream, peer_addr) = listener.accept().await?;
            Ok(AcceptedLocalClient::Tcp {
                stream,
                peer_addr,
                bound_addr: *bound_addr,
            })
        }
        #[cfg(unix)]
        BoundDialListener::Unix {
            listener,
            expected_uid,
            ..
        } => {
            let (stream, _addr) = listener.accept().await?;
            Ok(AcceptedLocalClient::Unix {
                stream,
                expected_uid: *expected_uid,
            })
        }
    }
}

async fn write_http_response_and_close<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    response: &[u8],
) {
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        let _ = writer.write_all(response).await;
        let _ = writer.flush().await;
        let _ = writer.shutdown().await;
    })
    .await;
}

/// Handles one locally accepted TCP or Unix socket connection on a persistent dial.
///
/// Security invariant (`RT-7`): ALWAYS executes local peer-UID verification AND HTTP/1.1
/// CSRF/framing validation (in `http_mode`) OR raw-TCP HTTP/h2c prefix checking (in raw TCP
/// mode) **BEFORE** checking remote Layer-0/QUIC state or returning `503 Service Unavailable`.
async fn handle_persistent_dial_client(
    client: AcceptedLocalClient,
    shared: Arc<DialSharedState>,
    dial_cancel: CancellationToken,
) {
    match client {
        AcceptedLocalClient::Tcp {
            stream,
            peer_addr,
            bound_addr,
        } => {
            let _ = stream.set_nodelay(true);

            // 1. Mandatory same-UID loopback verification FIRST (`RT-7`).
            let uid_ok = tokio::task::spawn_blocking(move || {
                verify_loopback_tcp_peer_uid(peer_addr, bound_addr)
            })
            .await
            .is_ok_and(|res| res.is_ok());
            if !uid_ok {
                debug!(%peer_addr, %bound_addr, "rejected loopback persistent dial TCP peer");
                return;
            }

            let (mut local_read, mut local_write) = stream.into_split();

            // 2. Mandatory HTTP CSRF / raw-TCP HTTP-prefix validation BEFORE touching remote or 503 (`RT-7`).
            enum TcpLocalStart {
                Raw(Vec<u8>),
                Http1(ValidatedHttp1Request),
            }

            let start = if shared.spec.http_mode {
                let outcome = tokio::select! {
                    biased;
                    _ = dial_cancel.cancelled() => return,
                    res = read_and_validate_http1_head(
                        &mut local_read,
                        HttpHostPolicy::LoopbackPort(bound_addr.port()),
                        HTTP_MODE_HEAD_READ_TIMEOUT,
                    ) => res,
                };
                match outcome {
                    HttpHeadInspectOutcome::Allowed(validated) => TcpLocalStart::Http1(validated),
                    HttpHeadInspectOutcome::EmptyEof => return,
                    HttpHeadInspectOutcome::BadRequest(reason) => {
                        debug!(%peer_addr, %bound_addr, reason, "blocked malformed --http request before remote dial");
                        write_http_response_and_close(
                            &mut local_write,
                            HTTP_400_BAD_REQUEST_RESPONSE,
                        )
                        .await;
                        return;
                    }
                    HttpHeadInspectOutcome::Forbidden(reason) => {
                        debug!(%peer_addr, %bound_addr, reason, "blocked CSRF/Host --http request before remote dial");
                        write_http_response_and_close(
                            &mut local_write,
                            HTTP_403_FORBIDDEN_RESPONSE,
                        )
                        .await;
                        return;
                    }
                }
            } else {
                let outcome = tokio::select! {
                    biased;
                    _ = dial_cancel.cancelled() => return,
                    res = inspect_raw_tcp_initial_bytes(
                        &mut local_read,
                        RAW_TCP_PREFIX_INSPECT_TIMEOUT,
                    ) => res,
                };
                match outcome {
                    RawTcpInspectOutcome::Allowed(bytes) => TcpLocalStart::Raw(bytes),
                    RawTcpInspectOutcome::EmptyEof
                    | RawTcpInspectOutcome::BlockedHttpPrefix
                    | RawTcpInspectOutcome::TimedOut
                    | RawTcpInspectOutcome::IoError(_) => return,
                }
            };

            // 3. Lazy-connect / open bound remote stream (returns 503 ONLY in http_mode after
            //    local UID + CSRF checks passed!).
            let Ok((send, recv, _active_guard, direct_loss, streams_cancel)) =
                shared.open_lazy_stream(&dial_cancel).await
            else {
                if shared.spec.http_mode {
                    write_http_response_and_close(
                        &mut local_write,
                        HTTP_503_SERVICE_UNAVAILABLE_RESPONSE,
                    )
                    .await;
                }
                return;
            };

            let combined_cancel = dial_cancel.child_token();
            let cancel_bridge = combined_cancel.clone();
            let bridge_task = tokio::spawn(async move {
                tokio::select! {
                    biased;
                    _ = direct_loss.cancelled() => cancel_bridge.cancel(),
                    _ = streams_cancel.cancelled() => cancel_bridge.cancel(),
                }
            });

            match start {
                TcpLocalStart::Raw(initial_bytes) => {
                    splice_quic_and_stream(
                        send,
                        recv,
                        local_read,
                        local_write,
                        initial_bytes,
                        combined_cancel,
                    )
                    .await;
                }
                TcpLocalStart::Http1(validated) => {
                    splice_quic_and_http1_stream(
                        send,
                        recv,
                        local_read,
                        local_write,
                        validated,
                        combined_cancel,
                    )
                    .await;
                }
            }
            bridge_task.abort();
        }

        #[cfg(unix)]
        AcceptedLocalClient::Unix {
            stream,
            expected_uid,
        } => {
            // 1. Mandatory same-UID Unix socket peer verification FIRST (`RT-7`).
            let peer_ok = stream
                .peer_cred()
                .is_ok_and(|cred| cred.uid() == expected_uid);
            if !peer_ok {
                debug!("rejected persistent dial Unix socket peer with mismatched UID");
                return;
            }

            let (mut local_read, mut local_write) = stream.into_split();

            // 2. When `http_mode` is enabled on a Unix socket dial (`Sec P1-4`), enforce strict
            //    HTTP/1.1 head & loopback-only Host validation BEFORE touching remote or 503.
            let validated_http = if shared.spec.http_mode {
                let outcome = tokio::select! {
                    biased;
                    _ = dial_cancel.cancelled() => return,
                    res = read_and_validate_http1_head(
                        &mut local_read,
                        HttpHostPolicy::UnixSocket,
                        HTTP_MODE_HEAD_READ_TIMEOUT,
                    ) => res,
                };
                match outcome {
                    HttpHeadInspectOutcome::Allowed(v) => Some(v),
                    HttpHeadInspectOutcome::EmptyEof => return,
                    HttpHeadInspectOutcome::BadRequest(reason) => {
                        debug!(reason, "blocked malformed --http UDS request before remote dial");
                        write_http_response_and_close(
                            &mut local_write,
                            HTTP_400_BAD_REQUEST_RESPONSE,
                        )
                        .await;
                        return;
                    }
                    HttpHeadInspectOutcome::Forbidden(reason) => {
                        debug!(reason, "blocked CSRF/Host --http UDS request before remote dial");
                        write_http_response_and_close(
                            &mut local_write,
                            HTTP_403_FORBIDDEN_RESPONSE,
                        )
                        .await;
                        return;
                    }
                }
            } else {
                None
            };

            // 3. Lazy-connect / open bound remote stream (returns 503 ONLY in http_mode after
            //    local UID + HTTP head validation passed; raw UDS closes cleanly on failure).
            let Ok((send, recv, _active_guard, direct_loss, streams_cancel)) =
                shared.open_lazy_stream(&dial_cancel).await
            else {
                if shared.spec.http_mode {
                    write_http_response_and_close(
                        &mut local_write,
                        HTTP_503_SERVICE_UNAVAILABLE_RESPONSE,
                    )
                    .await;
                }
                return;
            };

            let combined_cancel = dial_cancel.child_token();
            let cancel_bridge = combined_cancel.clone();
            let bridge_task = tokio::spawn(async move {
                tokio::select! {
                    biased;
                    _ = direct_loss.cancelled() => cancel_bridge.cancel(),
                    _ = streams_cancel.cancelled() => cancel_bridge.cancel(),
                }
            });

            if let Some(validated) = validated_http {
                splice_quic_and_http1_stream(
                    send,
                    recv,
                    local_read,
                    local_write,
                    validated,
                    combined_cancel,
                )
                .await;
            } else {
                splice_quic_and_stream(
                    send,
                    recv,
                    local_read,
                    local_write,
                    Vec::new(),
                    combined_cancel,
                )
                .await;
            }
            bridge_task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hogman_dag::Ed25519SecretKey;

    fn sample_pk() -> Ed25519PublicKey {
        Ed25519SecretKey::generate().unwrap().public_key()
    }

    #[test]
    fn short_dial_and_service_slug_errors_omit_udp_framing_prefix() {
        let own_pk = sample_pk();
        let remote_pk = sample_pk();
        let dg = DialGuard::new();

        let bad_name = LocalDialSpec::tcp(
            "d1",
            "api",
            remote_pk.to_hex(),
            "127.0.0.1:19090".parse().unwrap(),
        );
        let name_err = bad_name.validate(&own_pk, &dg).unwrap_err().to_string();
        assert_eq!(
            name_err,
            "invalid dial name \"d1\": stream service slug must be 3..=32 chars, got 2"
        );
        assert!(!name_err.contains("UDP framing error:"));

        let bad_svc = LocalDialSpec::tcp(
            "web",
            "s1",
            remote_pk.to_hex(),
            "127.0.0.1:19090".parse().unwrap(),
        );
        let svc_err = bad_svc.validate(&own_pk, &dg).unwrap_err().to_string();
        assert_eq!(
            svc_err,
            "invalid dial service \"s1\": stream service slug must be 3..=32 chars, got 2"
        );
        assert!(!svc_err.contains("UDP framing error:"));
    }

    #[test]
    fn dials_file_roundtrip_strict_io_and_validation_invariants() {
        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let dir = std::env::temp_dir().join(format!("hm-dials-io-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = dir.join("dials.json");
        assert!(LocalDialsFile::load_from_file_optional(&path).unwrap().is_none());

        let own_pk = sample_pk();
        let remote_pk = sample_pk();
        let dg = DialGuard::new().with_forbidden_unix_prefixes(vec![dir.join("state")]);

        // Roundtrip valid TCP (+ UDS on Unix) specs.
        let mut file = LocalDialsFile::empty();
        let mut tcp_spec = LocalDialSpec::tcp(
            "api-tcp",
            "api",
            remote_pk.to_hex().to_uppercase(),
            "127.0.0.1:19090".parse().unwrap(),
        );
        tcp_spec.http_mode = true;
        file.upsert_dial(tcp_spec);
        let uds_path = dir.join("egress").join("tickets.sock");
        #[cfg(unix)]
        file.upsert_dial(LocalDialSpec::unix(
            "tickets",
            "tickets",
            remote_pk.to_hex(),
            uds_path.display().to_string(),
        ));
        file.save_to_file(&path).unwrap();

        let loaded = LocalDialsFile::load_from_file_optional(&path)
            .unwrap()
            .expect("dials.json exists");
        let validated = loaded.validate_entries(&own_pk, &dg).unwrap();
        #[cfg(unix)]
        assert_eq!(validated.len(), 2);
        #[cfg(not(unix))]
        {
            assert_eq!(validated.len(), 1);
            assert!(
                LocalDialSpec::unix(
                    "tickets",
                    "tickets",
                    remote_pk.to_hex(),
                    uds_path.display().to_string(),
                )
                .validate(&own_pk, &dg)
                .is_err(),
                "bind_unix persistent dial must fail closed on non-Unix platforms"
            );
        }

        // Unknown fields rejected (deny_unknown_fields).
        let with_unknown = format!(
            r#"{{"version":1,"dials":[{{"name":"api","service":"api","peer_id":"{}","bind_tcp":"127.0.0.1:19090","extra":1}}]}}"#,
            remote_pk.to_hex()
        );
        assert!(serde_json::from_str::<LocalDialsFile>(&with_unknown).is_err());

        // Port 0 and privileged port < 1024 rejected.
        for bad_port in [0u16, 22, 80, 1023] {
            let bad = LocalDialSpec::tcp(
                "badport",
                "api",
                remote_pk.to_hex(),
                SocketAddr::from(([127, 0, 0, 1], bad_port)),
            );
            assert!(
                bad.validate(&own_pk, &dg).is_err(),
                "port {bad_port} must be rejected"
            );
        }

        // Self-peer rejected.
        let self_dial = LocalDialSpec::tcp(
            "self-d",
            "api",
            own_pk.to_hex(),
            "127.0.0.1:19091".parse().unwrap(),
        );
        assert!(self_dial.validate(&own_pk, &dg).is_err());

        // http_mode on bind_unix is permitted with hardened loopback-only Host validation (`Sec P1-4`).
        #[cfg(unix)]
        {
            let mut http_uds = LocalDialSpec::unix(
                "http-uds",
                "api",
                remote_pk.to_hex(),
                uds_path.display().to_string(),
            );
            http_uds.http_mode = true;
            let validated_http_uds = http_uds
                .validate(&own_pk, &dg)
                .expect("http_mode on bind_unix must be allowed");
            assert!(validated_http_uds.http_mode);
        }

        // unix:// URL rejected, both bind_tcp and bind_unix rejected, neither rejected.
        assert!(
            LocalDialSpec::unix("u", "api", remote_pk.to_hex(), "unix:///tmp/a.sock")
                .validate(&own_pk, &dg)
                .is_err()
        );
        let mut both = LocalDialSpec::tcp(
            "both",
            "api",
            remote_pk.to_hex(),
            "127.0.0.1:19092".parse().unwrap(),
        );
        both.bind_unix = Some(uds_path.display().to_string());
        assert!(both.validate(&own_pk, &dg).is_err());
        let mut neither = both.clone();
        neither.bind_tcp = None;
        neither.bind_unix = None;
        assert!(neither.validate(&own_pk, &dg).is_err());

        // DialGuard forbidden prefix (`<state_dir>`) rejected.
        #[cfg(unix)]
        {
            let in_state = LocalDialSpec::unix(
                "sneaky",
                "api",
                remote_pk.to_hex(),
                dir.join("state").join("x.sock").display().to_string(),
            );
            assert!(in_state.validate(&own_pk, &dg).is_err());
        }

        // Exceeding MAX_PERSISTENT_DIALS_PER_PEN (32) rejected.
        let too_many: Vec<LocalDialSpec> = (0..=MAX_PERSISTENT_DIALS_PER_PEN)
            .map(|i| {
                LocalDialSpec::tcp(
                    format!("dial-{i:02}"),
                    "api",
                    remote_pk.to_hex(),
                    format!("127.0.0.1:{}", 20000 + i).parse().unwrap(),
                )
            })
            .collect();
        assert!(LocalDialsFile::new(too_many).validate_entries(&own_pk, &dg).is_err());

        // Strict 0600 | O_NOFOLLOW checks on disk.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(LocalDialsFile::load_from_file_optional(&path).is_err());
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let link = dir.join("dials-link.json");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(LocalDialsFile::load_from_file_optional(&link).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dial_event_damper_coalesces_flaps_dedups_and_bypasses_for_terminal_states() {
        let mut damper = DialEventDamper::new(Duration::from_secs(1));
        let t0 = Instant::now();

        // First transition emits immediately.
        assert_eq!(
            damper.record("idle", None, t0),
            Some(("idle".to_owned(), None))
        );
        // Identical duplicate suppressed.
        assert_eq!(damper.record("idle", None, t0 + Duration::from_millis(10)), None);

        // Rapid flaps within 1s are damped (coalesced into latest pending).
        assert_eq!(
            damper.record("reconnecting", Some("remote_closed"), t0 + Duration::from_millis(100)),
            None
        );
        assert!(damper.next_flush_deadline().is_some());
        assert_eq!(
            damper.record("connected", None, t0 + Duration::from_millis(200)),
            None
        );
        assert_eq!(
            damper.record("reconnecting", Some("direct_loss"), t0 + Duration::from_millis(300)),
            None
        );

        // Before 1s deadline: flush_if_due returns None.
        assert_eq!(damper.flush_if_due(t0 + Duration::from_millis(900)), None);

        // At >= 1s: flush_if_due emits ONLY the latest settled state!
        assert_eq!(
            damper.flush_if_due(t0 + Duration::from_millis(1000)),
            Some(("reconnecting".to_owned(), Some("direct_loss".to_owned())))
        );
        assert!(damper.next_flush_deadline().is_none());

        // If a rapid flap returns to the already-emitted state within 1s, pending clears!
        let t1 = t0 + Duration::from_millis(1000);
        assert_eq!(
            damper.record("connected", None, t1 + Duration::from_millis(100)),
            None
        );
        assert!(damper.next_flush_deadline().is_some());
        assert_eq!(
            damper.record(
                "reconnecting",
                Some("direct_loss"),
                t1 + Duration::from_millis(200)
            ),
            None
        );
        assert!(
            damper.next_flush_deadline().is_none(),
            "returning to already-emitted state must cancel pending flush"
        );

        // Terminal states (`denied`, `stopped`) ALWAYS bypass the 1s min_interval immediately!
        assert_eq!(
            damper.record("denied", Some("peer_revoked"), t1 + Duration::from_millis(250)),
            Some(("denied".to_owned(), Some("peer_revoked".to_owned())))
        );
        assert_eq!(
            damper.record("stopped", Some("pen_revoked"), t1 + Duration::from_millis(260)),
            Some(("stopped".to_owned(), Some("pen_revoked".to_owned())))
        );
        // Duplicate terminal state is still suppressed.
        assert_eq!(
            damper.record("stopped", Some("pen_revoked"), t1 + Duration::from_millis(270)),
            None
        );
    }

    #[test]
    fn sleep_wake_detector_flags_wall_clock_jumps_over_threshold() {
        let mut det = SleepWakeDetector::new(Duration::from_secs(15));
        let t0_mono = det.last_mono;
        let t0_wall = det.last_wall;

        // Normal 5s tick -> no jump.
        assert!(!det.check_jumped(
            t0_mono + Duration::from_secs(5),
            t0_wall + Duration::from_secs(5),
        ));

        // Sleep/wake: monotonic moved 1s, wall-clock jumped 60s -> detected!
        assert!(det.check_jumped(
            t0_mono + Duration::from_secs(6),
            t0_wall + Duration::from_secs(65),
        ));

        // Subsequent normal tick -> no jump.
        assert!(!det.check_jumped(
            t0_mono + Duration::from_secs(11),
            t0_wall + Duration::from_secs(70),
        ));
    }

    #[tokio::test]
    async fn sec_p0_3_open_lazy_stream_aborts_immediately_on_mid_connect_revocation() {
        use hogman_net::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};

        hogman_net::ensure_crypto_provider();
        let gid = GroupId::generate().unwrap();
        let local_sk = Ed25519SecretKey::generate().unwrap();
        let remote_sk = Ed25519SecretKey::generate().unwrap();
        let remote_pk = remote_sk.public_key();

        let mut ep_cfg =
            PenEndpointConfig::new(*gid.as_bytes(), *local_sk.as_bytes(), Vec::new());
        ep_cfg.allow_relay_disabled = true;
        ep_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        let endpoint = ManagedPenEndpoint::bind(ep_cfg).await.unwrap();

        // Bind and immediately shut down a ghost peer so `StreamClientConnection::connect()`
        // blocks inside the 5 s Direct-Path Barrier until aborted by mid-connect revocation.
        let mut ghost_cfg =
            PenEndpointConfig::new(*gid.as_bytes(), *remote_sk.as_bytes(), Vec::new());
        ghost_cfg.allow_relay_disabled = true;
        ghost_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        ghost_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        let ghost_ep = ManagedPenEndpoint::bind(ghost_cfg).await.unwrap();
        let ghost_addrs = ghost_ep.bound_sockets();
        ghost_ep.shutdown().await;

        let mut table = LivePenRouteTable::default();
        table.active_members.insert(local_sk.public_key());
        table.active_members.insert(remote_pk);
        table.active_hosts.insert(remote_pk);
        table.direct_addrs.insert(remote_pk, ghost_addrs);
        let routes = Arc::new(RwLock::new(table));
        let (routes_version, _rx) = watch::channel(0u64);
        let pen_cancel = CancellationToken::new();

        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let state_dir = std::env::temp_dir().join(format!("hm-dial-p03-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&state_dir).unwrap();
        let inner = DaemonInner::new_for_test(state_dir.clone());

        let entries = Arc::new(DashMap::new());
        entries.insert(
            "ollama".to_owned(),
            DialListEntry {
                pen_slug: "lab".to_owned(),
                group_id: gid.to_hex(),
                name: "ollama".to_owned(),
                service: "ollama".to_owned(),
                peer_id: remote_pk.to_hex(),
                bind: "127.0.0.1:19434".to_owned(),
                state: "idle".to_owned(),
                last_error_reason: None,
                persistent: true,
                http_mode: false,
                allow_relay: false,
            },
        );

        let shared = Arc::new(DialSharedState {
            spec: ValidatedDialSpec {
                name: "ollama".to_owned(),
                service: "ollama".to_owned(),
                peer_id: remote_pk,
                peer_id_hex: remote_pk.to_hex(),
                bind: DialBindTarget::Tcp("127.0.0.1:19434".parse().unwrap()),
                http_mode: false,
                allow_relay: false,
            },
            pen_slug: "lab".to_owned(),
            group_id: gid,
            endpoint: Arc::clone(&endpoint),
            routes: Arc::clone(&routes),
            routes_version: routes_version.clone(),
            pen_cancel: pen_cancel.clone(),
            inner,
            event_bus: DaemonEventBus::new(),
            allow_insecure_http: true,
            timings: DialSupervisorTimings::default(),
            entries: Arc::clone(&entries),
            pool: Mutex::new(DialConnPool::new()),
            connect_lock: Mutex::new(()),
            damper: std::sync::Mutex::new(DialEventDamper::new(Duration::from_millis(10))),
            sleep_detector: std::sync::Mutex::new(SleepWakeDetector::default()),
            state_notify: tokio::sync::Notify::new(),
        });

        let dial_cancel = pen_cancel.child_token();
        let started = Instant::now();

        // Spawn revocation 150 ms after `open_lazy_stream` enters `connect()`.
        let routes_bg = Arc::clone(&routes);
        let version_bg = routes_version.clone();
        let revoker = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            {
                let mut tbl = routes_bg.write().unwrap();
                tbl.active_members.remove(&remote_pk);
                tbl.active_hosts.remove(&remote_pk);
            }
            let _ = version_bg.send(1);
        });

        let res = shared.open_lazy_stream(&dial_cancel).await;
        revoker.await.unwrap();
        let elapsed = started.elapsed();

        assert!(
            res.is_err(),
            "mid-connect peer revocation MUST abort open_lazy_stream fail-closed"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "mid-connect revocation must abort promptly (not wait 5s barrier), took {elapsed:?}"
        );
        let entry = entries.get("ollama").unwrap();
        assert_eq!(entry.state, "denied");
        assert_eq!(entry.last_error_reason.as_deref(), Some("peer_revoked"));
        assert!(
            shared.pool.lock().await.conn.is_none(),
            "revoked peer connection must never be cached in pool"
        );

        endpoint.shutdown().await;
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn fric024_dial_supervisor_sets_relay_handshake_timeout_not_direct_loss_on_handshake_timeout() {
        use hogman_net::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};

        hogman_net::ensure_crypto_provider();
        let gid = GroupId::generate().unwrap();
        let local_sk = Ed25519SecretKey::generate().unwrap();
        let remote_sk = Ed25519SecretKey::generate().unwrap();
        let remote_pk = remote_sk.public_key();

        let mut ep_cfg =
            PenEndpointConfig::new(*gid.as_bytes(), *local_sk.as_bytes(), Vec::new());
        ep_cfg.allow_relay_disabled = true;
        ep_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        let endpoint = ManagedPenEndpoint::bind(ep_cfg).await.unwrap();

        // Bind and immediately shut down a ghost peer so QUIC/relay handshake times out before QNT.
        let mut ghost_cfg =
            PenEndpointConfig::new(*gid.as_bytes(), *remote_sk.as_bytes(), Vec::new());
        ghost_cfg.allow_relay_disabled = true;
        ghost_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        ghost_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        let ghost_ep = ManagedPenEndpoint::bind(ghost_cfg).await.unwrap();
        let ghost_addrs = ghost_ep.bound_sockets();
        ghost_ep.shutdown().await;

        let mut table = LivePenRouteTable::default();
        table.active_members.insert(local_sk.public_key());
        table.active_members.insert(remote_pk);
        table.active_hosts.insert(remote_pk);
        table.direct_addrs.insert(remote_pk, ghost_addrs);
        let routes = Arc::new(RwLock::new(table));
        let (routes_version, _rx) = watch::channel(0u64);
        let pen_cancel = CancellationToken::new();

        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let state_dir = std::env::temp_dir().join(format!("hm-dial-fric024-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&state_dir).unwrap();
        let inner = DaemonInner::new_for_test(state_dir.clone());

        let entries = Arc::new(DashMap::new());
        entries.insert(
            "ollama".to_owned(),
            DialListEntry {
                pen_slug: "lab".to_owned(),
                group_id: gid.to_hex(),
                name: "ollama".to_owned(),
                service: "ollama".to_owned(),
                peer_id: remote_pk.to_hex(),
                bind: "127.0.0.1:19435".to_owned(),
                state: "idle".to_owned(),
                last_error_reason: None,
                persistent: true,
                http_mode: false,
                allow_relay: false,
            },
        );

        let timings = DialSupervisorTimings {
            connect_timeout: Some(Duration::from_millis(200)),
            ..Default::default()
        };

        let shared = Arc::new(DialSharedState {
            spec: ValidatedDialSpec {
                name: "ollama".to_owned(),
                service: "ollama".to_owned(),
                peer_id: remote_pk,
                peer_id_hex: remote_pk.to_hex(),
                bind: DialBindTarget::Tcp("127.0.0.1:19435".parse().unwrap()),
                http_mode: false,
                allow_relay: false,
            },
            pen_slug: "lab".to_owned(),
            group_id: gid,
            endpoint: Arc::clone(&endpoint),
            routes: Arc::clone(&routes),
            routes_version,
            pen_cancel: pen_cancel.clone(),
            inner,
            event_bus: DaemonEventBus::new(),
            allow_insecure_http: true,
            timings,
            entries: Arc::clone(&entries),
            pool: Mutex::new(DialConnPool::new()),
            connect_lock: Mutex::new(()),
            damper: std::sync::Mutex::new(DialEventDamper::new(Duration::from_millis(10))),
            sleep_detector: std::sync::Mutex::new(SleepWakeDetector::default()),
            state_notify: tokio::sync::Notify::new(),
        });

        let dial_cancel = pen_cancel.child_token();
        let res = shared.open_lazy_stream(&dial_cancel).await;
        assert!(res.is_err(), "unreachable ghost peer must fail");

        let entry = entries.get("ollama").unwrap();
        assert_eq!(entry.state, "reconnecting");
        assert_eq!(
            entry.last_error_reason.as_deref(),
            Some("relay_handshake_timeout"),
            "handshake timeout must record relay_handshake_timeout (not direct_loss)"
        );

        endpoint.shutdown().await;
        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
