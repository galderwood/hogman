//! Per-pen persistent unified connect specification (`<state_dir>/pens/<gid_hex>/connects.json`),
//! lazy on-demand [`ConnectSupervisor`] supporting BOTH `ALPN_STREAM` (TCP/HTTP-identity, 1
//! dedicated QUIC connection per connect) and `ALPN_GAME` (UDP/TCP+UDP Direct-Only via
//! [`GameClientTunnel`]) with dynamic framing/transport auto-detection from verified TOFU-pinned
//! `SignedHostShares`, per-connect flap-damped host-only [`DaemonEvent::DialStateChanged`] emitter,
//! and live ephemeral connect tracking (`RT-1`, `RT-2`, `RT-5`, `RT-6`, `RT-7`, `RT-8`, `RUN-023`).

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

use hogman_dag::{Ed25519PublicKey, GameProtocol as DagGameProtocol, GroupId};
use hogman_hostd::config::{
    read_strict_owner_file, read_strict_owner_file_optional, write_strict_owner_file,
};
#[cfg(unix)]
use hogman_hostd::unix_sock::validate_unix_socket_path;
#[cfg(unix)]
use hogman_hostd::ssrf::ForbiddenUnixPathGuard;
use hogman_hostd::ssrf::{DialGuard, unmap_ip};
use hogman_net::endpoint::ManagedPenEndpoint;
use hogman_net::stream::validate_stream_service_slug;
use hogman_net::transport::PeerEndpointAddr;

use crate::game_client::{
    DEFAULT_HOST_ACTIVITY_CHECK_INTERVAL, DEFAULT_UDP_CLIENT_IDLE_TIMEOUT, GameClientTunnel,
    GameProtocol, GameTunnelConfig, LiveHostActivityMonitor,
};
use crate::ops::{ConnectAlpn, ResolvedConnectService, format_short_device_fingerprint};
use crate::peer_uid::verify_loopback_tcp_peer_uid;
use crate::state::{ClientStore, validate_control_plane_url};
use crate::stream_forward::{
    HTTP_400_BAD_REQUEST_RESPONSE, HTTP_403_FORBIDDEN_RESPONSE,
    HTTP_503_SERVICE_UNAVAILABLE_RESPONSE, HTTP_MODE_HEAD_READ_TIMEOUT, HttpHeadInspectOutcome,
    HttpHostPolicy, MAX_LOCAL_STREAM_FORWARD_CONNS, RAW_TCP_PREFIX_INSPECT_TIMEOUT,
    RawTcpInspectOutcome, StreamClientConnection, StreamOpenError, ValidatedHttp1Request,
    build_stream_bind_preamble, inspect_raw_tcp_initial_bytes, read_and_validate_http1_head,
    splice_quic_and_http1_stream, splice_quic_and_stream,
};
#[cfg(unix)]
use crate::stream_forward::{
    HardenedUnixSocketGuard, bind_hardened_stream_unix_listener_pre_registered,
};

use super::events::{DaemonEvent, DaemonEventBus};
use super::ipc::verify_pen_active_host_by_group_id;
use super::resolver::LivePenRouteTable;
use super::runtime::DaemonInner;

/// Current schema version for [`LocalConnectsFile`].
pub const LOCAL_CONNECTS_FILE_VERSION: u32 = 1;

/// Maximum persistent connects allowed per pen (`RT-8`).
pub const MAX_PERSISTENT_CONNECTS_PER_PEN: usize = 32;

/// Maximum persistent connects allowed across all pens on one host (`RT-8`).
pub const MAX_PERSISTENT_CONNECTS_TOTAL: usize = 64;

/// Maximum allowed size of a local `connects.json` file (`256 KiB`).
pub const MAX_LOCAL_CONNECTS_FILE_BYTES: u64 = 256 * 1024;

/// Minimum interval between non-terminal `DialStateChanged` events per connect (`1 s`, `RT-1`).
pub const CONNECT_STATE_MIN_EMIT_INTERVAL: Duration = Duration::from_secs(1);

/// Slow bind retry interval when a connect enters `bind_error` (e.g. missing `0700` tmpfs parent dir, `RT-7`).
pub const CONNECT_BIND_ERROR_RETRY_INTERVAL: Duration = Duration::from_secs(30);

/// Idle duration after which a cached QUIC connection with zero active streams is closed (`5 m`, `RT-6`).
pub const CONNECT_IDLE_CONN_CLOSE_AFTER: Duration = Duration::from_secs(5 * 60);

/// Wall-clock vs monotonic-clock jump threshold triggering `endpoint.network_change()` (`15 s`, `RT-6`).
pub const CONNECT_SLEEP_WAKE_JUMP_THRESHOLD: Duration = Duration::from_secs(15);

/// Initial exponential reconnect backoff after repeated QUIC transport failures (`250 ms`, `PERF-005`).
pub const CONNECT_BACKOFF_INITIAL: Duration = Duration::from_millis(250);

/// Maximum exponential reconnect backoff after repeated QUIC transport failures (`30 s`).
pub const CONNECT_BACKOFF_MAX: Duration = Duration::from_secs(30);

/// Housekeeping poll cadence inside each managed persistent connect loop.
const CONNECT_HOUSEKEEPING_TICK: Duration = Duration::from_secs(5);

/// Returns the default per-pen `0600` `connects.json` path (`<state_dir>/pens/<gid_hex>/connects.json`).
pub fn default_connects_file_path(state_dir: &Path, group_id: &GroupId) -> PathBuf {
    state_dir
        .join("pens")
        .join(group_id.to_hex())
        .join("connects.json")
}

/// Per-pen local `connects.json` schema (`0600 | O_NOFOLLOW`, `<= 256 KiB`, `deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalConnectsFile {
    /// Schema version (must equal [`LOCAL_CONNECTS_FILE_VERSION`] = `1`).
    pub version: u32,
    /// Persistent unified connect specifications managed by `ConnectSupervisor`.
    #[serde(default)]
    pub connects: Vec<LocalConnectSpec>,
}

impl Default for LocalConnectsFile {
    fn default() -> Self {
        Self::empty()
    }
}

/// A single persistent connect specification in [`LocalConnectsFile`].
///
/// Transport protocol (`ALPN_STREAM` vs `ALPN_GAME`), HTTP-identity framing, and direct-only vs
/// relay policy are resolved dynamically from the host's verified `SignedHostShares` (with TOFU
/// host pinning when `peer_id` is omitted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalConnectSpec {
    /// Unique per-pen connect alias (`validate_stream_service_slug`, `3..=32` chars).
    pub name: String,
    /// Remote listener service slug (`validate_stream_service_slug`, `3..=32` chars).
    pub service: String,
    /// Optional explicit 64-hex Ed25519 remote peer public key (`!= own_device_pubkey`).
    /// When `None`, `ConnectSupervisor` resolves via TOFU pin / unique verified `SignedHostShares`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<String>,
    /// Loopback TCP/UDP bind address (fixed port `>= 1024`; port `0` rejected for persisted connects).
    /// Exactly one of `bind_tcp` or `bind_unix` must be `Some`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_tcp: Option<SocketAddr>,
    /// Absolute owner-only Unix socket path (`<= 103` bytes, never `unix://`, TCP listeners only).
    /// Exactly one of `bind_tcp` or `bind_unix` must be `Some`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_unix: Option<String>,
}

/// Typed bind target extracted from a validated [`LocalConnectSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ConnectBindTarget {
    Tcp(SocketAddr),
    Unix(PathBuf),
}

impl ConnectBindTarget {
    pub fn display_string(&self) -> String {
        match self {
            Self::Tcp(addr) => addr.to_string(),
            Self::Unix(path) => path.display().to_string(),
        }
    }
}

/// Validated runtime representation of one [`LocalConnectSpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedConnectSpec {
    pub name: String,
    pub service: String,
    pub peer_id: Option<Ed25519PublicKey>,
    pub peer_id_hex: Option<String>,
    pub bind: ConnectBindTarget,
}

impl LocalConnectSpec {
    /// Constructs a persistent loopback TCP/UDP connect specification.
    pub fn tcp(
        name: impl Into<String>,
        service: impl Into<String>,
        peer_id: Option<String>,
        bind_tcp: SocketAddr,
    ) -> Self {
        Self {
            name: name.into(),
            service: service.into(),
            peer_id: peer_id.map(|p| p.trim().to_ascii_lowercase()),
            bind_tcp: Some(bind_tcp),
            bind_unix: None,
        }
    }

    /// Constructs a persistent Unix domain socket connect specification.
    pub fn unix(
        name: impl Into<String>,
        service: impl Into<String>,
        peer_id: Option<String>,
        bind_unix: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            service: service.into(),
            peer_id: peer_id.map(|p| p.trim().to_ascii_lowercase()),
            bind_tcp: None,
            bind_unix: Some(bind_unix.into()),
        }
    }

    /// Validates this connect specification against slug grammar, optional exact 64-hex non-self
    /// `peer_id`, typed bind constraints (`>= 1024` loopback TCP or `<= 103` B absolute UDS),
    /// and static [`DialGuard`] rules.
    pub fn validate(
        &self,
        own_device_pubkey: &Ed25519PublicKey,
        dial_guard: &DialGuard,
    ) -> anyhow::Result<ValidatedConnectSpec> {
        let name = validate_stream_service_slug(&self.name)
            .map_err(|err| anyhow::anyhow!("invalid connect name {:?}: {err}", self.name))?;
        let service = validate_stream_service_slug(&self.service)
            .map_err(|err| anyhow::anyhow!("invalid connect service {:?}: {err}", self.service))?;

        let (peer_id, peer_id_hex) = match &self.peer_id {
            Some(raw) => {
                if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
                    bail!(
                        "connect {:?} peer_id must be an exact 64-hex Ed25519 public key",
                        name
                    );
                }
                let hex = raw.to_ascii_lowercase();
                let pk = Ed25519PublicKey::from_hex(&hex)
                    .map_err(|err| anyhow::anyhow!("connect {:?} invalid peer_id: {err}", name))?;
                pk.validate().map_err(|err| {
                    anyhow::anyhow!("connect {:?} invalid Ed25519 peer_id: {err}", name)
                })?;
                if pk == *own_device_pubkey {
                    bail!(
                        "connect {:?} refuses self-peer {}; connect directly to the local service instead",
                        name,
                        hex
                    );
                }
                (Some(pk), Some(hex))
            }
            None => (None, None),
        };

        let bind = match (&self.bind_tcp, &self.bind_unix) {
            (Some(addr), None) => {
                let canonical_ip = unmap_ip(addr.ip());
                if !canonical_ip.is_loopback() {
                    bail!(
                        "connect {:?} bind_tcp {addr} must be a loopback address (127.0.0.1 or ::1)",
                        name
                    );
                }
                if addr.port() == 0 {
                    bail!(
                        "connect {:?} bind_tcp port 0 is forbidden for persisted connects; choose a fixed port >= 1024",
                        name
                    );
                }
                if addr.port() < 1024 {
                    bail!(
                        "connect {:?} bind_tcp port {} must be >= 1024 for persisted connects",
                        name,
                        addr.port()
                    );
                }
                ConnectBindTarget::Tcp(SocketAddr::new(canonical_ip, addr.port()))
            }
            (None, Some(raw_unix)) => {
                #[cfg(not(unix))]
                {
                    let _ = (raw_unix, dial_guard);
                    bail!(
                        "connect {:?} bind_unix is not supported on Windows (use loopback TCP bind_tcp instead)",
                        name
                    );
                }
                #[cfg(unix)]
                {
                    if raw_unix.starts_with("unix://") {
                        bail!(
                            "connect {:?} bind_unix must be a raw absolute filesystem path, not a unix:// URL",
                            name
                        );
                    }
                    let validated_path = validate_unix_socket_path(raw_unix).map_err(|err| {
                        anyhow::anyhow!("connect {:?} invalid bind_unix path: {err}", name)
                    })?;
                    dial_guard
                        .check_unix_socket_path_static(&validated_path)
                        .map_err(|err| {
                            anyhow::anyhow!(
                                "connect {:?} bind_unix blocked by DialGuard: {err}",
                                name
                            )
                        })?;
                    ConnectBindTarget::Unix(validated_path)
                }
            }
            (Some(_), Some(_)) => {
                bail!(
                    "connect {:?} must set exactly one of bind_tcp or bind_unix, not both",
                    name
                );
            }
            (None, None) => {
                bail!("connect {:?} must set either bind_tcp or bind_unix", name);
            }
        };

        Ok(ValidatedConnectSpec {
            name,
            service,
            peer_id,
            peer_id_hex,
            bind,
        })
    }
}

impl LocalConnectsFile {
    /// Creates a new v1 [`LocalConnectsFile`].
    pub fn new(connects: Vec<LocalConnectSpec>) -> Self {
        Self {
            version: LOCAL_CONNECTS_FILE_VERSION,
            connects,
        }
    }

    /// Creates an empty v1 [`LocalConnectsFile`].
    pub fn empty() -> Self {
        Self::new(Vec::new())
    }

    /// Inserts or replaces a connect specification keyed strictly by unique `name`.
    pub fn upsert_connect(&mut self, mut spec: LocalConnectSpec) {
        spec.peer_id = spec.peer_id.map(|p| p.trim().to_ascii_lowercase());
        if let Some(existing) = self.connects.iter_mut().find(|d| d.name == spec.name) {
            *existing = spec;
        } else {
            self.connects.push(spec);
        }
        self.connects.sort_by(|a, b| a.name.cmp(&b.name));
    }

    /// Removes a connect specification keyed strictly by unique `name`, returning `true` if removed.
    pub fn remove_connect(&mut self, name: &str) -> bool {
        let before = self.connects.len();
        self.connects.retain(|d| d.name != name);
        self.connects.len() != before
    }

    /// Loads and parses a [`LocalConnectsFile`] from disk with strict `0600`/`0400` + `O_NOFOLLOW`.
    pub fn load_from_file(path: &Path) -> anyhow::Result<Self> {
        let raw = read_strict_owner_file(path, MAX_LOCAL_CONNECTS_FILE_BYTES)?;
        parse_local_connects_json(path, &raw)
    }

    /// Loads a [`LocalConnectsFile`] if it exists, returning `Ok(None)` ONLY on genuine `ENOENT`.
    pub fn load_from_file_optional(path: &Path) -> anyhow::Result<Option<Self>> {
        let Some(raw) = read_strict_owner_file_optional(path, MAX_LOCAL_CONNECTS_FILE_BYTES)?
        else {
            return Ok(None);
        };
        Ok(Some(parse_local_connects_json(path, &raw)?))
    }

    /// Atomically writes this [`LocalConnectsFile`] with strict `0600 | O_NOFOLLOW` protection.
    pub fn save_to_file(&self, path: &Path) -> anyhow::Result<()> {
        if self.version != LOCAL_CONNECTS_FILE_VERSION {
            bail!(
                "refusing to write LocalConnectsFile with unsupported version {} (expected {LOCAL_CONNECTS_FILE_VERSION})",
                self.version
            );
        }
        if self.connects.len() > MAX_PERSISTENT_CONNECTS_PER_PEN {
            bail!(
                "refusing to write LocalConnectsFile with {} connects (maximum {MAX_PERSISTENT_CONNECTS_PER_PEN} per pen)",
                self.connects.len()
            );
        }
        let bytes = serde_json::to_vec_pretty(self)?;
        write_strict_owner_file(path, &bytes, MAX_LOCAL_CONNECTS_FILE_BYTES)?;
        Ok(())
    }

    /// Validates every entry in this file, enforcing `version == 1`, per-pen cap (`32`),
    /// unique `name`, non-duplicate bind targets within the file, and [`LocalConnectSpec::validate`].
    pub fn validate_entries(
        &self,
        own_device_pubkey: &Ed25519PublicKey,
        dial_guard: &DialGuard,
    ) -> anyhow::Result<Vec<ValidatedConnectSpec>> {
        if self.version != LOCAL_CONNECTS_FILE_VERSION {
            bail!(
                "unsupported LocalConnectsFile version {} (expected {LOCAL_CONNECTS_FILE_VERSION})",
                self.version
            );
        }
        if self.connects.len() > MAX_PERSISTENT_CONNECTS_PER_PEN {
            bail!(
                "persistent connect count {} exceeds maximum ({MAX_PERSISTENT_CONNECTS_PER_PEN}) per pen",
                self.connects.len()
            );
        }

        let mut out = Vec::with_capacity(self.connects.len());
        let mut seen_names = HashSet::with_capacity(self.connects.len());
        let mut seen_binds = HashSet::with_capacity(self.connects.len());
        for spec in &self.connects {
            let validated = spec.validate(own_device_pubkey, dial_guard)?;
            if !seen_names.insert(validated.name.clone()) {
                bail!(
                    "duplicate persistent connect name {:?} in connects.json",
                    validated.name
                );
            }
            if !seen_binds.insert(validated.bind.clone()) {
                bail!(
                    "duplicate bind target {} in connects.json",
                    validated.bind.display_string()
                );
            }
            out.push(validated);
        }
        Ok(out)
    }
}

fn parse_local_connects_json(path: &Path, raw: &str) -> anyhow::Result<LocalConnectsFile> {
    let parsed: LocalConnectsFile = serde_json::from_str(raw).map_err(|err| {
        anyhow::anyhow!(
            "failed to parse local connects file {}: {err}",
            path.display()
        )
    })?;
    if parsed.version != LOCAL_CONNECTS_FILE_VERSION {
        bail!(
            "unsupported local connects file {} version {} (expected {LOCAL_CONNECTS_FILE_VERSION})",
            path.display(),
            parsed.version
        );
    }
    Ok(parsed)
}

/// Read-only listing entry returned by `hogman connect list [--json]` and `ipc.sock` `list_connects`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectListEntry {
    pub pen_slug: String,
    pub group_id: String,
    pub name: String,
    pub service: String,
    /// Resolved/pinned 64-hex remote peer ID, or `"unpinned"` while awaiting first discovery.
    pub peer_id: String,
    /// Resolved protocol (`"tcp"` | `"udp"` | `"tcp_udp"`).
    pub proto: String,
    pub bind: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_reason: Option<String>,
    pub persistent: bool,
    pub http_mode: bool,
    pub direct_only: bool,
}

/// Live daemon-tracked ephemeral `hogman connect` session entry (`RT-8`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EphemeralConnectEntry {
    pub service: String,
    pub peer_id: String,
    pub proto: String,
    pub bind: String,
    pub http_mode: bool,
    pub direct_only: bool,
    pub state: String,
}

/// RAII guard removing a tracked ephemeral connect from [`super::runtime::RunningPen::ephemeral_connects`]
/// on drop (`RT-8`).
pub(super) struct EphemeralConnectGuard {
    map: Arc<DashMap<u64, EphemeralConnectEntry>>,
    id: u64,
}

impl EphemeralConnectGuard {
    pub(super) fn register(
        map: Arc<DashMap<u64, EphemeralConnectEntry>>,
        id: u64,
        entry: EphemeralConnectEntry,
    ) -> Self {
        map.insert(id, entry);
        Self { map, id }
    }
}

impl Drop for EphemeralConnectGuard {
    fn drop(&mut self) {
        self.map.remove(&self.id);
    }
}

/// RAII guard claiming exclusive ownership of one loopback TCP bind address across all pens
/// and registering its port in `DaemonInner`'s refcounted `DialGuard.forbidden_self_ports` (`RT-5`).
pub(super) struct ClaimedConnectTcpGuard {
    inner: Arc<DaemonInner>,
    addr: SocketAddr,
}

impl ClaimedConnectTcpGuard {
    pub(super) fn try_claim(inner: Arc<DaemonInner>, addr: SocketAddr) -> anyhow::Result<Self> {
        let canonical = SocketAddr::new(unmap_ip(addr.ip()), addr.port());
        {
            let mut claimed = inner
                .claimed_connect_tcp_binds
                .lock()
                .expect("claimed_connect_tcp_binds lock poisoned");
            if !claimed.insert(canonical) {
                bail!(
                    "loopback TCP bind address {canonical} is already claimed by another connect"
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

impl Drop for ClaimedConnectTcpGuard {
    fn drop(&mut self) {
        self.inner.unregister_forbidden_port(self.addr.port());
        let mut claimed = self
            .inner
            .claimed_connect_tcp_binds
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        claimed.remove(&self.addr);
    }
}

/// Per-connect coalescer and flap damper for [`DaemonEvent::DialStateChanged`] (`RT-1`):
/// - Suppresses identical `(state, reason)` repeats.
/// - Emits terminal states (`"stopped"`, `"denied"`) immediately (bypassing the 1s interval).
/// - Rate-limits non-terminal transitions (`"idle"`, `"connected"`, `"reconnecting"`, `"bind_error"`)
///   to at most 1 emission per `min_interval` (`1 s`), coalescing intermediate flaps and flushing
///   the final settled state once `min_interval` elapses so subscribers never get stuck on stale
///   transitional state.
#[derive(Debug, Clone)]
pub struct ConnectEventDamper {
    last_emitted: Option<(String, Option<String>)>,
    last_emitted_at: Option<Instant>,
    pending: Option<(String, Option<String>)>,
    min_interval: Duration,
}

impl Default for ConnectEventDamper {
    fn default() -> Self {
        Self::new(CONNECT_STATE_MIN_EMIT_INTERVAL)
    }
}

impl ConnectEventDamper {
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
        Self::new(CONNECT_SLEEP_WAKE_JUMP_THRESHOLD)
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

/// Configurable timings for [`ConnectSupervisor`] (production defaults with test overrides).
#[derive(Debug, Clone, Copy)]
pub(super) struct ConnectSupervisorTimings {
    pub bind_error_retry_interval: Duration,
    pub idle_conn_close_after: Duration,
    pub backoff_initial: Duration,
    pub backoff_max: Duration,
    pub housekeeping_tick: Duration,
    pub event_min_interval: Duration,
    pub connect_timeout: Option<Duration>,
}

impl Default for ConnectSupervisorTimings {
    fn default() -> Self {
        Self {
            bind_error_retry_interval: CONNECT_BIND_ERROR_RETRY_INTERVAL,
            idle_conn_close_after: CONNECT_IDLE_CONN_CLOSE_AFTER,
            backoff_initial: CONNECT_BACKOFF_INITIAL,
            backoff_max: CONNECT_BACKOFF_MAX,
            housekeeping_tick: CONNECT_HOUSEKEEPING_TICK,
            event_min_interval: CONNECT_STATE_MIN_EMIT_INTERVAL,
            connect_timeout: None,
        }
    }
}

struct ManagedConnectHandle {
    spec: ValidatedConnectSpec,
    cancel: CancellationToken,
    stop_reason: Arc<std::sync::Mutex<Option<&'static str>>>,
    task: JoinHandle<()>,
}

/// Per-pen lazy-connect persistent unified supervisor (`ALPN_STREAM` + `ALPN_GAME`, `RT-1`,
/// `RT-2`, `RT-5`, `RT-6`, `RT-7`, `RT-8`, `RUN-023` C5).
pub(super) struct ConnectSupervisor {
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
    timings: ConnectSupervisorTimings,
    entries: Arc<DashMap<String, ConnectListEntry>>,
    managed: Mutex<HashMap<String, ManagedConnectHandle>>,
}

impl ConnectSupervisor {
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
            timings: ConnectSupervisorTimings::default(),
            entries: Arc::new(DashMap::new()),
            managed: Mutex::new(HashMap::new()),
        })
    }

    /// Returns a deterministic snapshot of all persistent connects managed for this pen.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) fn list_connects(&self) -> Vec<ConnectListEntry> {
        let mut out: Vec<ConnectListEntry> = self.entries.iter().map(|e| e.value().clone()).collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Returns the number of persistent connects currently managed by this pen's supervisor.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) fn persistent_connect_count(&self) -> usize {
        self.entries.len()
    }

    /// Snapshots the TCP and Unix socket binds currently managed by this pen's persistent
    /// connects so [`DaemonInner::validate_pen_config_candidate`] can subtract ONLY this pen's
    /// own currently-managed persistent connects when computing the effective baseline
    /// [`DialGuard`] and `claimed_connect_tcp_binds`.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) async fn current_persistent_bind_snapshot(&self) -> (Vec<SocketAddr>, Vec<PathBuf>) {
        let managed = self.managed.lock().await;
        let mut tcp_binds = Vec::new();
        let mut unix_binds = Vec::new();
        for handle in managed.values() {
            match &handle.spec.bind {
                ConnectBindTarget::Tcp(addr) => tcp_binds.push(*addr),
                ConnectBindTarget::Unix(path) => unix_binds.push(path.clone()),
            }
        }
        (tcp_binds, unix_binds)
    }

    /// Reconciles this pen's persistent connects against `<state_dir>/pens/<gid>/connects.json`.
    ///
    /// Fails closed WITHOUT modifying currently running connects if `connects.json` fails strict
    /// `0600 | O_NOFOLLOW` I/O, JSON parsing, or validation.
    pub(super) async fn reconcile_from_disk(
        self: &Arc<Self>,
        inner: &Arc<DaemonInner>,
    ) -> anyhow::Result<()> {
        let connects_path = default_connects_file_path(&inner.config.state_dir, &self.group_id);
        let own_pk = self.own_device_pubkey;
        let dial_guard = self.dial_guard.clone();

        let desired =
            tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<ValidatedConnectSpec>> {
                match LocalConnectsFile::load_from_file_optional(&connects_path)? {
                    None => Ok(Vec::new()),
                    Some(file) => file.validate_entries(&own_pk, &dial_guard),
                }
            })
            .await
            .map_err(|err| anyhow::anyhow!("connects.json load task panicked: {err}"))??;

        self.reconcile_specs(desired, inner).await
    }

    /// Atomically reconciles managed persistent connects against a validated desired spec list.
    async fn reconcile_specs(
        self: &Arc<Self>,
        desired: Vec<ValidatedConnectSpec>,
        inner: &Arc<DaemonInner>,
    ) -> anyhow::Result<()> {
        let mut managed = self.managed.lock().await;

        let desired_map: HashMap<String, ValidatedConnectSpec> = desired
            .into_iter()
            .map(|spec| (spec.name.clone(), spec))
            .collect();

        // 1. Tear down removed or modified connects FIRST so TCP/UDS guards and global permits
        //    are released cleanly before spawning replacements.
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

        // 2. Spawn newly added or modified connects, awaiting each connect's initial bind/reserve
        //    barrier so `DialGuard` holds all connect UDS paths & TCP ports BEFORE HostdServer
        //    starts/reloads (`RT-5`) and before `ReloadConnects` IPC returns!
        let mut spawn_specs: Vec<ValidatedConnectSpec> = desired_map
            .into_values()
            .filter(|spec| !managed.contains_key(&spec.name))
            .collect();
        spawn_specs.sort_by(|a, b| a.name.cmp(&b.name));

        let mut global_cap_hit = false;
        for spec in spawn_specs {
            let Ok(global_slot) = Arc::clone(&inner.persistent_connect_slots).try_acquire_owned()
            else {
                warn!(
                    pen = %self.pen_slug,
                    connect = %spec.name,
                    limit = MAX_PERSISTENT_CONNECTS_TOTAL,
                    "global persistent connect limit reached; refusing additional persistent connect"
                );
                global_cap_hit = true;
                continue;
            };

            let connect_cancel = self.pen_cancel.child_token();
            let stop_reason = Arc::new(std::sync::Mutex::new(None));
            let (ready_tx, ready_rx) = oneshot::channel();

            let initial_entry = ConnectListEntry {
                pen_slug: self.pen_slug.clone(),
                group_id: self.group_id.to_hex(),
                name: spec.name.clone(),
                service: spec.service.clone(),
                peer_id: spec
                    .peer_id_hex
                    .clone()
                    .unwrap_or_else(|| "unpinned".to_owned()),
                proto: "tcp".to_owned(),
                bind: spec.bind.display_string(),
                state: "idle".to_owned(),
                last_error_reason: None,
                persistent: true,
                http_mode: false,
                direct_only: true,
            };
            self.entries.insert(spec.name.clone(), initial_entry);

            let task = tokio::spawn(run_managed_connect(ManagedConnectContext {
                spec: spec.clone(),
                pen_slug: self.pen_slug.clone(),
                group_id: self.group_id,
                own_device_pubkey: self.own_device_pubkey,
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
                cancel: connect_cancel.clone(),
                stop_reason: Arc::clone(&stop_reason),
                _global_slot: global_slot,
                ready_tx: Some(ready_tx),
            }));

            let _ = tokio::time::timeout(Duration::from_secs(3), ready_rx).await;

            managed.insert(
                spec.name.clone(),
                ManagedConnectHandle {
                    spec,
                    cancel: connect_cancel,
                    stop_reason,
                    task,
                },
            );
        }

        if global_cap_hit {
            bail!(
                "global persistent connect cap ({MAX_PERSISTENT_CONNECTS_TOTAL}) exceeded across pens"
            );
        }
        Ok(())
    }

    /// Stops all managed persistent connects cleanly (closing active streams/tunnels, dropping
    /// cached QUIC connections, unlinking bound UDS sockets, releasing `DialGuard` entries, and
    /// emitting terminal `DialStateChanged { state: "stopped", reason }`).
    pub(super) async fn shutdown(&self, reason: Option<&'static str>) {
        let handles: Vec<(String, ManagedConnectHandle)> = {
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

struct ManagedConnectContext {
    spec: ValidatedConnectSpec,
    pen_slug: String,
    group_id: GroupId,
    own_device_pubkey: Ed25519PublicKey,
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
    timings: ConnectSupervisorTimings,
    entries: Arc<DashMap<String, ConnectListEntry>>,
    cancel: CancellationToken,
    stop_reason: Arc<std::sync::Mutex<Option<&'static str>>>,
    _global_slot: OwnedSemaphorePermit,
    ready_tx: Option<oneshot::Sender<()>>,
}

#[derive(Debug, Clone)]
struct ResolvedConnectPolicy {
    host_peer_id: Ed25519PublicKey,
    peer_addr: PeerEndpointAddr,
    gossip_cbor: Vec<Vec<u8>>,
    alpn: ConnectAlpn,
    proto: DagGameProtocol,
    game_fqdn: Option<String>,
    http_identity: bool,
    direct_only: bool,
    needs_tofu_pin: bool,
}

#[derive(Debug)]
enum ConnectResolution {
    Ready(Box<ResolvedConnectPolicy>),
    Denied {
        reason: &'static str,
        #[allow(dead_code)]
        peer_id_hex: Option<String>,
    },
    Unavailable {
        reason: &'static str,
    },
}

struct ConnectConnPool {
    conn: Option<Arc<StreamClientConnection>>,
    conn_peer_id: Option<Ed25519PublicKey>,
    conn_direct_only: bool,
    conn_gen: u64,
    active_streams: usize,
    last_idle_since: Option<Instant>,
    consecutive_failures: u32,
    next_retry_after: Option<Instant>,
    streams_cancel: CancellationToken,
}

impl ConnectConnPool {
    fn new() -> Self {
        Self {
            conn: None,
            conn_peer_id: None,
            conn_direct_only: true,
            conn_gen: 0,
            active_streams: 0,
            last_idle_since: None,
            consecutive_failures: 0,
            next_retry_after: None,
            streams_cancel: CancellationToken::new(),
        }
    }
}

/// Shared runtime state between the connect accept loop and per-client handler tasks.
struct ConnectSharedState {
    spec: ValidatedConnectSpec,
    pen_slug: String,
    group_id: GroupId,
    own_device_pubkey: Ed25519PublicKey,
    endpoint: Arc<ManagedPenEndpoint>,
    routes: Arc<RwLock<LivePenRouteTable>>,
    routes_version: watch::Sender<u64>,
    pen_cancel: CancellationToken,
    inner: Arc<DaemonInner>,
    event_bus: DaemonEventBus,
    allow_insecure_http: bool,
    timings: ConnectSupervisorTimings,
    entries: Arc<DashMap<String, ConnectListEntry>>,
    pool: Mutex<ConnectConnPool>,
    connect_lock: Mutex<()>,
    damper: std::sync::Mutex<ConnectEventDamper>,
    sleep_detector: std::sync::Mutex<SleepWakeDetector>,
    state_notify: tokio::sync::Notify,
}

fn proto_wire_str(proto: DagGameProtocol) -> &'static str {
    match proto {
        DagGameProtocol::Tcp => "tcp",
        DagGameProtocol::Udp => "udp",
        DagGameProtocol::TcpUdp => "tcp_udp",
    }
}

impl ConnectSharedState {
    fn build_peer_addr(
        &self,
        host_pk: Ed25519PublicKey,
        relays: Vec<url::Url>,
        route_direct: Vec<SocketAddr>,
    ) -> PeerEndpointAddr {
        let hint_direct = self
            .inner
            .direct_hints
            .read()
            .expect("direct_hints lock poisoned")
            .get(&self.group_id)
            .and_then(|m| m.get(&host_pk))
            .cloned()
            .unwrap_or_default();

        let mut peer_addr = PeerEndpointAddr::new(*host_pk.as_bytes());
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
        peer_addr
    }

    fn policy_from_service(
        &self,
        svc: &ResolvedConnectService,
        relays: Vec<url::Url>,
        route_direct: Vec<SocketAddr>,
        gossip_cbor: Vec<Vec<u8>>,
        needs_tofu_pin: bool,
    ) -> ResolvedConnectPolicy {
        let peer_addr = self.build_peer_addr(svc.host_peer_id, relays, route_direct);
        ResolvedConnectPolicy {
            host_peer_id: svc.host_peer_id,
            peer_addr,
            gossip_cbor,
            alpn: svc.alpn,
            proto: svc.proto,
            game_fqdn: svc.game_fqdn.clone(),
            http_identity: svc.http_identity,
            direct_only: svc.direct_only,
            needs_tofu_pin,
        }
    }

    /// Evaluates verified Layer-0 peer authority, TOFU host pinning, and host-advertised
    /// framing/transport flags strictly from [`LivePenRouteTable`].
    fn evaluate_connect_resolution(&self) -> ConnectResolution {
        let tbl = self.routes.read().expect("route table lock poisoned");

        // Case 1: Explicit `peer` specified in `connects.json`.
        if let Some(explicit_pk) = self.spec.peer_id {
            if !tbl.active_members.contains(&explicit_pk) {
                return ConnectResolution::Denied {
                    reason: "peer_revoked",
                    peer_id_hex: Some(explicit_pk.to_hex()),
                };
            }
            if !tbl.active_hosts.contains(&explicit_pk) {
                return ConnectResolution::Denied {
                    reason: "peer_not_host",
                    peer_id_hex: Some(explicit_pk.to_hex()),
                };
            }
            let relays = tbl.allowed_relay_urls.clone();
            let route_direct = tbl
                .direct_addrs
                .get(&explicit_pk)
                .cloned()
                .unwrap_or_default();
            let gossip_cbor = tbl.recent_gossip_cbor.clone();

            if let Some(svc) = tbl
                .resolved_connect_services
                .iter()
                .find(|s| s.host_peer_id == explicit_pk && s.slug == self.spec.service)
            {
                let policy =
                    self.policy_from_service(svc, relays, route_direct, gossip_cbor, false);
                drop(tbl);
                if policy.alpn == ConnectAlpn::Game
                    && matches!(self.spec.bind, ConnectBindTarget::Unix(_))
                {
                    return ConnectResolution::Denied {
                        reason: "udp_unix_unsupported",
                        peer_id_hex: Some(explicit_pk.to_hex()),
                    };
                }
                return ConnectResolution::Ready(Box::new(policy));
            }

            // Explicit peer is an active host, not advertising via SignedHostShares (e.g.,
            // ephemeral `hogman listen --temp` TCP listener): default cleanly to direct-only TCP.
            drop(tbl);
            let peer_addr = self.build_peer_addr(explicit_pk, relays, route_direct);
            return ConnectResolution::Ready(Box::new(ResolvedConnectPolicy {
                host_peer_id: explicit_pk,
                peer_addr,
                gossip_cbor,
                alpn: ConnectAlpn::Stream,
                proto: DagGameProtocol::Tcp,
                game_fqdn: None,
                http_identity: false,
                direct_only: true,
                needs_tofu_pin: false,
            }));
        }

        // Case 2: No explicit `peer` -> fail-closed TOFU host pinning.
        if tbl.orphaned_stream_slugs.contains(&self.spec.service) {
            return ConnectResolution::Denied {
                reason: "host_orphaned",
                peer_id_hex: None,
            };
        }

        let relays = tbl.allowed_relay_urls.clone();
        let gossip_cbor = tbl.recent_gossip_cbor.clone();

        if let Some(&pinned_pk) = tbl.pinned_stream_hosts.get(&self.spec.service) {
            if !tbl.active_members.contains(&pinned_pk) {
                return ConnectResolution::Denied {
                    reason: "peer_revoked",
                    peer_id_hex: Some(pinned_pk.to_hex()),
                };
            }
            if !tbl.active_hosts.contains(&pinned_pk) {
                return ConnectResolution::Denied {
                    reason: "peer_not_host",
                    peer_id_hex: Some(pinned_pk.to_hex()),
                };
            }
            if let Some(svc) = tbl
                .resolved_connect_services
                .iter()
                .find(|s| s.host_peer_id == pinned_pk && s.slug == self.spec.service)
            {
                let route_direct = tbl
                    .direct_addrs
                    .get(&pinned_pk)
                    .cloned()
                    .unwrap_or_default();
                let policy =
                    self.policy_from_service(svc, relays, route_direct, gossip_cbor, false);
                drop(tbl);
                if policy.alpn == ConnectAlpn::Game
                    && matches!(self.spec.bind, ConnectBindTarget::Unix(_))
                {
                    return ConnectResolution::Denied {
                        reason: "udp_unix_unsupported",
                        peer_id_hex: Some(pinned_pk.to_hex()),
                    };
                }
                return ConnectResolution::Ready(Box::new(policy));
            }
            let other_advertiser = tbl.resolved_connect_services.iter().any(|s| {
                s.slug == self.spec.service
                    && s.host_peer_id != pinned_pk
                    && s.host_peer_id != self.own_device_pubkey
            });
            if other_advertiser {
                return ConnectResolution::Denied {
                    reason: "host_changed",
                    peer_id_hex: Some(pinned_pk.to_hex()),
                };
            }
            return ConnectResolution::Unavailable {
                reason: "service_unavailable",
            };
        }

        // Unpinned: check remote verified advertisers.
        let candidates: Vec<&ResolvedConnectService> = tbl
            .resolved_connect_services
            .iter()
            .filter(|s| s.slug == self.spec.service && s.host_peer_id != self.own_device_pubkey)
            .collect();
        match candidates.as_slice() {
            [] => ConnectResolution::Unavailable {
                reason: "service_not_found",
            },
            [svc] => {
                let host_pk = svc.host_peer_id;
                if !tbl.active_members.contains(&host_pk) {
                    return ConnectResolution::Denied {
                        reason: "peer_revoked",
                        peer_id_hex: Some(host_pk.to_hex()),
                    };
                }
                if !tbl.active_hosts.contains(&host_pk) {
                    return ConnectResolution::Denied {
                        reason: "peer_not_host",
                        peer_id_hex: Some(host_pk.to_hex()),
                    };
                }
                let route_direct = tbl.direct_addrs.get(&host_pk).cloned().unwrap_or_default();
                let policy =
                    self.policy_from_service(svc, relays, route_direct, gossip_cbor, true);
                drop(tbl);
                if policy.alpn == ConnectAlpn::Game
                    && matches!(self.spec.bind, ConnectBindTarget::Unix(_))
                {
                    return ConnectResolution::Denied {
                        reason: "udp_unix_unsupported",
                        peer_id_hex: Some(host_pk.to_hex()),
                    };
                }
                ConnectResolution::Ready(Box::new(policy))
            }
            _ => ConnectResolution::Denied {
                reason: "ambiguous_host",
                peer_id_hex: None,
            },
        }
    }

    /// Persists a first-connect TOFU host pin atomically into `ClientStore` and mirrors it
    /// into [`LivePenRouteTable::pinned_stream_hosts`].
    async fn persist_tofu_pin_if_needed(&self, host_pk: Ed25519PublicKey) -> bool {
        let slug = self.spec.service.clone();
        let gid = self.group_id;
        let state_dir = self.inner.config.state_dir.clone();
        let res = {
            let _store_guard = self.inner.store_lock.lock().await;
            tokio::task::spawn_blocking(move || -> anyhow::Result<bool> {
                let mut store = ClientStore::open(state_dir)?;
                let Some(mut rec) = store.get_pen(&gid).cloned() else {
                    return Ok(false);
                };
                if rec.orphaned_stream_slugs.contains(&slug) {
                    return Ok(false);
                }
                if let Some(&existing) = rec.pinned_stream_hosts.get(&slug) {
                    return Ok(existing == host_pk);
                }
                rec.pinned_stream_hosts.insert(slug, host_pk);
                store.upsert_pen(rec)?;
                Ok(true)
            })
            .await
        };
        match res {
            Ok(Ok(true)) => {
                {
                    let mut tbl = self.routes.write().expect("route table lock poisoned");
                    tbl.pinned_stream_hosts
                        .entry(self.spec.service.clone())
                        .or_insert(host_pk);
                }
                info!(
                    pen = %self.pen_slug,
                    service = %self.spec.service,
                    host_fp = %format_short_device_fingerprint(&host_pk),
                    "pinned persistent connect service host on first verified discovery (TOFU)"
                );
                true
            }
            Ok(Ok(false)) => false,
            Ok(Err(err)) => {
                warn!(
                    pen = %self.pen_slug,
                    service = %self.spec.service,
                    %err,
                    "failed persisting TOFU host pin for persistent connect"
                );
                false
            }
            Err(err) => {
                warn!(
                    pen = %self.pen_slug,
                    service = %self.spec.service,
                    %err,
                    "TOFU pin persistence task panicked"
                );
                false
            }
        }
    }

    fn sync_entry_metadata(&self, policy: &ResolvedConnectPolicy) {
        if let Some(mut entry) = self.entries.get_mut(&self.spec.name) {
            entry.peer_id = policy.host_peer_id.to_hex();
            entry.proto = proto_wire_str(policy.proto).to_owned();
            entry.http_mode = policy.http_identity;
            entry.direct_only = policy.direct_only;
        }
    }

    fn current_peer_id_for_event(&self) -> String {
        if let Some(ref hex) = self.spec.peer_id_hex {
            return hex.clone();
        }
        self.entries
            .get(&self.spec.name)
            .map(|e| e.peer_id.clone())
            .unwrap_or_else(|| "unpinned".to_owned())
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
            peer_id: self.current_peer_id_for_event(),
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
                connect = %self.spec.name,
                "detected wall-clock jump > 15s (sleep/wake); notifying endpoint network_change"
            );
            self.endpoint.endpoint().network_change().await;
            let mut pool = self.pool.lock().await;
            if pool.active_streams == 0
                && let Some(stale) = pool.conn.take()
            {
                pool.conn_peer_id = None;
                stale.close(b"network change after sleep/wake");
            }
        }
    }

    /// Immediately cancels all active streams for this connect, drops any cached QUIC connection,
    /// and transitions to `"denied"` (`peer_revoked` | `peer_not_host` | `host_changed` |
    /// `host_orphaned` | `ambiguous_host` | `udp_unix_unsupported`).
    async fn enforce_layer0_denied(&self, reason: &'static str) {
        let old_conn = {
            let mut pool = self.pool.lock().await;
            let prev_cancel = std::mem::replace(&mut pool.streams_cancel, CancellationToken::new());
            prev_cancel.cancel();
            pool.consecutive_failures = 0;
            pool.next_retry_after = None;
            pool.last_idle_since = None;
            pool.conn_peer_id = None;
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

    /// Resolves as soon as the target peer/pin becomes revoked, demoted, or hijacked in the live
    /// Layer-0 route table, used to abort in-flight `connect()` / `open_bi()` calls immediately
    /// (`Sec P0-3`).
    async fn wait_for_peer_authority_revoked(
        &self,
        routes_rx: &mut watch::Receiver<u64>,
        expected_host: Ed25519PublicKey,
    ) -> &'static str {
        loop {
            match self.evaluate_connect_resolution() {
                ConnectResolution::Denied { reason, .. } => return reason,
                ConnectResolution::Unavailable { reason } => return reason,
                ConnectResolution::Ready(policy) if policy.host_peer_id != expected_host => {
                    return "host_changed";
                }
                ConnectResolution::Ready(_) => {}
            }
            if routes_rx.changed().await.is_err() {
                return "peer_revoked";
            }
        }
    }

    /// Resolves the current verified TCP `http_identity` mode for this connect (used BEFORE
    /// touching the network in `handle_persistent_connect_client`, preserving `RT-7`).
    fn resolved_http_mode(&self) -> bool {
        match self.evaluate_connect_resolution() {
            ConnectResolution::Ready(p) => {
                self.sync_entry_metadata(&p);
                p.http_identity
            }
            _ => self
                .entries
                .get(&self.spec.name)
                .is_some_and(|e| e.http_mode),
        }
    }

    /// Acquires or lazily connects the cached `StreamClientConnection` (1 dedicated QUIC conn
    /// per connect, `RUN-023` C5) and opens one bound `ALPN_STREAM` bi-stream, implementing
    /// `RT-2` (uniform `Denied` does NOT kill cached conn or wedge connect), `RT-6` (1 transparent
    /// reconnect on transport error + exponential backoff on repeated failures), and `Sec P0-3`
    /// (in-flight `connect()` revocation TOCTOU protection).
    async fn open_lazy_stream(
        self: &Arc<Self>,
        connect_cancel: &CancellationToken,
    ) -> Result<
        (
            iroh::endpoint::SendStream,
            iroh::endpoint::RecvStream,
            ActiveConnectStreamGuard,
            CancellationToken,
            CancellationToken,
        ),
        (),
    > {
        let mut routes_rx = self.routes_version.subscribe();

        // 1. Always verify Layer-0 authority + TOFU pin BEFORE touching the network (`RT-2`).
        let policy = match self.evaluate_connect_resolution() {
            ConnectResolution::Ready(p) => {
                if p.alpn != ConnectAlpn::Stream {
                    return Err(());
                }
                if p.needs_tofu_pin && !self.persist_tofu_pin_if_needed(p.host_peer_id).await {
                    self.enforce_layer0_denied("host_changed").await;
                    return Err(());
                }
                self.sync_entry_metadata(&p);
                *p
            }
            ConnectResolution::Denied { reason, .. } => {
                self.enforce_layer0_denied(reason).await;
                return Err(());
            }
            ConnectResolution::Unavailable { reason } => {
                self.set_state("idle", Some(reason));
                return Err(());
            }
        };

        let expected_host = policy.host_peer_id;
        let _allow_relay = !policy.direct_only;

        self.check_sleep_wake_and_notify_network().await;

        let Ok(preamble) = build_stream_bind_preamble(&self.spec.service, &policy.gossip_cbor)
        else {
            return Err(());
        };

        // 2. Fast path: try an already-cached healthy QUIC connection first.
        //    Evict if host changed, direct_only tightened while relayed, or conn closed.
        let mut had_cached_conn = false;
        let cached = {
            let mut pool = self.pool.lock().await;
            let usable = pool.conn.as_ref().is_some_and(|c| {
                pool.conn_peer_id == Some(expected_host)
                    && (!policy.direct_only || !c.is_relayed())
                    && !c.direct_loss_token().is_cancelled()
                    && c.connection().close_reason().is_none()
            });
            if usable {
                let c = pool.conn.as_ref().expect("checked usable");
                Some((Arc::clone(c), pool.conn_gen, pool.streams_cancel.clone()))
            } else if let Some(stale) = pool.conn.take() {
                stale.close(b"cached connect policy changed or closed");
                pool.conn_peer_id = None;
                pool.conn_gen = pool.conn_gen.wrapping_add(1);
                pool.last_idle_since = None;
                had_cached_conn = true;
                None
            } else {
                None
            }
        };

        if let Some((conn, conn_gen, streams_cancel)) = cached {
            had_cached_conn = true;
            let open_res = tokio::select! {
                biased;
                _ = connect_cancel.cancelled() => return Err(()),
                _ = self.pen_cancel.cancelled() => return Err(()),
                _ = streams_cancel.cancelled() => return Err(()),
                reason = self.wait_for_peer_authority_revoked(&mut routes_rx, expected_host) => {
                    self.enforce_layer0_denied(reason).await;
                    return Err(());
                }
                res = conn.open_bound_stream_typed(&preamble) => res,
            };
            match open_res {
                Ok((mut send, mut recv)) => {
                    let Some(guard) = self
                        .enter_active_stream_if_authorized(
                            connect_cancel,
                            &streams_cancel,
                            expected_host,
                        )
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
                    // `RT-2`: uniform Denied does NOT drop cached QUIC conn or wedge the connect!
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

        // 3. Connect path (serialized via `connect_lock` to prevent reconnect stampedes).
        let _connect_guard = self.connect_lock.lock().await;

        let policy = match self.evaluate_connect_resolution() {
            ConnectResolution::Ready(p) => {
                if p.alpn != ConnectAlpn::Stream {
                    return Err(());
                }
                if p.needs_tofu_pin && !self.persist_tofu_pin_if_needed(p.host_peer_id).await {
                    self.enforce_layer0_denied("host_changed").await;
                    return Err(());
                }
                self.sync_entry_metadata(&p);
                *p
            }
            ConnectResolution::Denied { reason, .. } => {
                self.enforce_layer0_denied(reason).await;
                return Err(());
            }
            ConnectResolution::Unavailable { reason } => {
                self.set_state("idle", Some(reason));
                return Err(());
            }
        };
        let expected_host = policy.host_peer_id;
        let allow_relay = !policy.direct_only;
        let Ok(preamble) = build_stream_bind_preamble(&self.spec.service, &policy.gossip_cbor)
        else {
            return Err(());
        };

        let existing_or_backoff = {
            let pool = self.pool.lock().await;
            if let Some(ref c) = pool.conn
                && pool.conn_peer_id == Some(expected_host)
                && (!policy.direct_only || !c.is_relayed())
                && !c.direct_loss_token().is_cancelled()
                && c.connection().close_reason().is_none()
            {
                Ok(Some((
                    Arc::clone(c),
                    pool.conn_gen,
                    pool.streams_cancel.clone(),
                )))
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
                                &policy.peer_addr,
                                allow_relay,
                                timeout,
                            )
                            .await
                        }
                        None => {
                            StreamClientConnection::connect_typed(
                                &self.endpoint,
                                &policy.peer_addr,
                                allow_relay,
                            )
                            .await
                        }
                    }
                };
                let connect_res = tokio::select! {
                    biased;
                    _ = connect_cancel.cancelled() => return Err(()),
                    _ = self.pen_cancel.cancelled() => return Err(()),
                    reason = self.wait_for_peer_authority_revoked(&mut routes_rx, expected_host) => {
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
                        if connect_cancel.is_cancelled() || self.pen_cancel.is_cancelled() {
                            drop(pool);
                            new_conn.close(b"connect_cancelled");
                            return Err(());
                        }
                        match self.evaluate_connect_resolution() {
                            ConnectResolution::Ready(p) if p.host_peer_id == expected_host => {}
                            ConnectResolution::Denied { reason, .. } => {
                                drop(pool);
                                new_conn.close(reason.as_bytes());
                                self.enforce_layer0_denied(reason).await;
                                return Err(());
                            }
                            _ => {
                                drop(pool);
                                new_conn.close(b"host_changed");
                                self.enforce_layer0_denied("host_changed").await;
                                return Err(());
                            }
                        }
                        pool.conn_gen = pool.conn_gen.wrapping_add(1);
                        let conn_gen = pool.conn_gen;
                        pool.conn = Some(Arc::clone(&new_conn));
                        pool.conn_peer_id = Some(expected_host);
                        pool.conn_direct_only = policy.direct_only;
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
                            connect = %self.spec.name,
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
            _ = connect_cancel.cancelled() => return Err(()),
            _ = self.pen_cancel.cancelled() => return Err(()),
            _ = streams_cancel.cancelled() => return Err(()),
            reason = self.wait_for_peer_authority_revoked(&mut routes_rx, expected_host) => {
                self.enforce_layer0_denied(reason).await;
                return Err(());
            }
            res = conn.open_bound_stream_typed(&preamble) => res,
        };
        match open_res {
            Ok((mut send, mut recv)) => {
                let Some(guard) = self
                    .enter_active_stream_if_authorized(
                        connect_cancel,
                        &streams_cancel,
                        expected_host,
                    )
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
                // `RT-2`: keep the fresh QUIC conn cached; do NOT drop it or wedge the connect!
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
                pool.conn_peer_id = None;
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
    /// incrementing `active_streams` and returning an [`ActiveConnectStreamGuard`] (`Sec P0-3`).
    async fn enter_active_stream_if_authorized(
        self: &Arc<Self>,
        connect_cancel: &CancellationToken,
        streams_cancel: &CancellationToken,
        expected_host: Ed25519PublicKey,
    ) -> Option<ActiveConnectStreamGuard> {
        let denied_reason = {
            let mut pool = self.pool.lock().await;
            if connect_cancel.is_cancelled()
                || self.pen_cancel.is_cancelled()
                || streams_cancel.is_cancelled()
            {
                return None;
            }
            match self.evaluate_connect_resolution() {
                ConnectResolution::Ready(p) if p.host_peer_id == expected_host => {
                    pool.active_streams = pool.active_streams.saturating_add(1);
                    pool.last_idle_since = None;
                    return Some(ActiveConnectStreamGuard {
                        shared: Arc::clone(self),
                    });
                }
                ConnectResolution::Denied { reason, .. } => reason,
                _ => "host_changed",
            }
        };
        self.enforce_layer0_denied(denied_reason).await;
        None
    }
}

struct ActiveConnectStreamGuard {
    shared: Arc<ConnectSharedState>,
}

impl Drop for ActiveConnectStreamGuard {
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

enum BoundConnectListener {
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

/// Runs a persistent `ALPN_GAME` (`udp` or `tcp_udp`) Direct-Only tunnel loop on `bind_addr`,
/// re-checking Layer-0 authority & TOFU pins on every route update and returning cleanly if the
/// service transitions back to `ALPN_STREAM` or if `ctx.cancel` fires.
async fn run_persistent_game_connect_mode(
    shared: &Arc<ConnectSharedState>,
    ctx: &mut ManagedConnectContext,
    bind_addr: SocketAddr,
) {
    let mut consecutive_failures: u32 = 0;

    loop {
        if ctx.cancel.is_cancelled() {
            return;
        }
        let policy = match shared.evaluate_connect_resolution() {
            ConnectResolution::Ready(p) => {
                if p.alpn == ConnectAlpn::Stream {
                    // Service switched back to TCP ALPN_STREAM; return to outer mode dispatcher.
                    return;
                }
                if p.needs_tofu_pin && !shared.persist_tofu_pin_if_needed(p.host_peer_id).await {
                    shared.set_state("denied", Some("host_changed"));
                    if let Some(tx) = ctx.ready_tx.take() {
                        let _ = tx.send(());
                    }
                    tokio::select! {
                        biased;
                        _ = ctx.cancel.cancelled() => return,
                        r = ctx.routes_rx.changed() => {
                            if r.is_err() { return; }
                            continue;
                        }
                    }
                }
                shared.sync_entry_metadata(&p);
                *p
            }
            ConnectResolution::Denied { reason, .. } => {
                shared.set_state("denied", Some(reason));
                if let Some(tx) = ctx.ready_tx.take() {
                    let _ = tx.send(());
                }
                tokio::select! {
                    biased;
                    _ = ctx.cancel.cancelled() => return,
                    r = ctx.routes_rx.changed() => {
                        if r.is_err() { return; }
                        continue;
                    }
                }
            }
            ConnectResolution::Unavailable { reason } => {
                shared.set_state("idle", Some(reason));
                if let Some(tx) = ctx.ready_tx.take() {
                    let _ = tx.send(());
                }
                tokio::select! {
                    biased;
                    _ = ctx.cancel.cancelled() => return,
                    r = ctx.routes_rx.changed() => {
                        if r.is_err() { return; }
                        continue;
                    }
                }
            }
        };

        let Some(share_fqdn) = policy.game_fqdn.clone() else {
            shared.set_state("denied", Some("service_unavailable"));
            if let Some(tx) = ctx.ready_tx.take() {
                let _ = tx.send(());
            }
            return;
        };

        let host_pk = policy.host_peer_id;
        let state_res = {
            let _store_guard = ctx.inner.store_lock.lock().await;
            let state_dir = ctx.inner.config.state_dir.clone();
            let gid = ctx.group_id;
            tokio::task::spawn_blocking(move || {
                let mut store = ClientStore::open(state_dir)?;
                verify_pen_active_host_by_group_id(&mut store, &gid, &host_pk)
            })
            .await
        };
        let state = match state_res {
            Ok(Ok((_rec, st))) => st,
            _ => {
                shared.set_state("denied", Some("peer_not_host"));
                if let Some(tx) = ctx.ready_tx.take() {
                    let _ = tx.send(());
                }
                tokio::select! {
                    biased;
                    _ = ctx.cancel.cancelled() => return,
                    r = ctx.routes_rx.changed() => {
                        if r.is_err() { return; }
                        continue;
                    }
                }
            }
        };

        let monitor_state_dir = ctx.inner.config.state_dir.clone();
        let monitor_gid = ctx.group_id;
        let host_monitor = LiveHostActivityMonitor {
            check_host_active: Arc::new(move || {
                let mut live_store =
                    ClientStore::open(monitor_state_dir.clone()).map_err(|err| err.to_string())?;
                Ok(verify_pen_active_host_by_group_id(&mut live_store, &monitor_gid, &host_pk)
                    .is_ok())
            }),
            check_interval: DEFAULT_HOST_ACTIVITY_CHECK_INTERVAL,
        };

        let proto: GameProtocol = policy.proto.into();
        let tunnel_cfg = GameTunnelConfig {
            share_fqdn,
            host_addr: policy.peer_addr.clone(),
            protocol: proto,
            local_tcp_port: if matches!(proto, GameProtocol::Tcp | GameProtocol::TcpAndUdp) {
                bind_addr.port()
            } else {
                0
            },
            local_udp_port: if matches!(proto, GameProtocol::Udp | GameProtocol::TcpAndUdp) {
                bind_addr.port()
            } else {
                0
            },
            advisory_default_port: None,
            auto_reconnect: true,
            client_addr: None,
            udp_client_idle_timeout: DEFAULT_UDP_CLIENT_IDLE_TIMEOUT,
        };

        let start_res = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return,
            res = GameClientTunnel::start_verified(
                Arc::clone(&ctx.endpoint),
                tunnel_cfg,
                &state,
                Some(host_monitor),
            ) => res,
        };

        match start_res {
            Ok(tunnel) => {
                consecutive_failures = 0;
                shared.set_state("connected", None);
                if let Some(tx) = ctx.ready_tx.take() {
                    let _ = tx.send(());
                }
                info!(
                    pen = %ctx.pen_slug,
                    connect = %ctx.spec.name,
                    service = %ctx.spec.service,
                    proto = proto_wire_str(policy.proto),
                    bind = %bind_addr,
                    "started persistent Direct-Only ALPN_GAME connect tunnel"
                );
                loop {
                    let flush_deadline = shared.next_damper_deadline();
                    tokio::select! {
                        biased;
                        _ = ctx.cancel.cancelled() => {
                            tunnel.shutdown().await;
                            return;
                        }
                        _ = tunnel.closed() => {
                            tunnel.shutdown().await;
                            shared.set_state("reconnecting", Some("remote_closed"));
                            break;
                        }
                        r = ctx.routes_rx.changed() => {
                            if r.is_err() {
                                tunnel.shutdown().await;
                                return;
                            }
                            let still_valid = match shared.evaluate_connect_resolution() {
                                ConnectResolution::Ready(next) => {
                                    shared.sync_entry_metadata(&next);
                                    next.alpn == ConnectAlpn::Game
                                        && next.host_peer_id == host_pk
                                        && next.proto == policy.proto
                                        && next.game_fqdn == policy.game_fqdn
                                }
                                ConnectResolution::Denied { reason, .. } => {
                                    tunnel.shutdown().await;
                                    shared.set_state("denied", Some(reason));
                                    break;
                                }
                                ConnectResolution::Unavailable { reason } => {
                                    tunnel.shutdown().await;
                                    shared.set_state("idle", Some(reason));
                                    break;
                                }
                            };
                            if !still_valid {
                                tunnel.shutdown().await;
                                break;
                            }
                        }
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
            Err(err) => {
                consecutive_failures = consecutive_failures.saturating_add(1);
                let backoff = shared.compute_backoff(consecutive_failures);
                debug!(
                    pen = %ctx.pen_slug,
                    connect = %ctx.spec.name,
                    %err,
                    ?backoff,
                    "persistent ALPN_GAME connect failed; backing off"
                );
                shared.set_state("reconnecting", Some("direct_loss"));
                if let Some(tx) = ctx.ready_tx.take() {
                    let _ = tx.send(());
                }
                let sleep = tokio::time::sleep(backoff);
                tokio::pin!(sleep);
                tokio::select! {
                    biased;
                    _ = ctx.cancel.cancelled() => return,
                    _ = &mut sleep => {}
                    r = ctx.routes_rx.changed() => {
                        if r.is_err() { return; }
                    }
                }
            }
        }
    }
}

async fn run_managed_connect(mut ctx: ManagedConnectContext) {
    let shared = Arc::new(ConnectSharedState {
        spec: ctx.spec.clone(),
        pen_slug: ctx.pen_slug.clone(),
        group_id: ctx.group_id,
        own_device_pubkey: ctx.own_device_pubkey,
        endpoint: Arc::clone(&ctx.endpoint),
        routes: Arc::clone(&ctx.routes),
        routes_version: ctx.routes_version.clone(),
        pen_cancel: ctx.pen_cancel.clone(),
        inner: Arc::clone(&ctx.inner),
        event_bus: ctx.event_bus.clone(),
        allow_insecure_http: ctx.allow_insecure_http,
        timings: ctx.timings,
        entries: Arc::clone(&ctx.entries),
        pool: Mutex::new(ConnectConnPool::new()),
        connect_lock: Mutex::new(()),
        damper: std::sync::Mutex::new(ConnectEventDamper::new(ctx.timings.event_min_interval)),
        sleep_detector: std::sync::Mutex::new(SleepWakeDetector::default()),
        state_notify: tokio::sync::Notify::new(),
    });

    // Reserve DialGuard entries BEFORE attempting local bind and BEFORE signalling ready_tx
    // so HostdServer cannot start or reload targeting this connect's TCP port or UDS path (`RT-5`)!
    let mut tcp_guard: Option<ClaimedConnectTcpGuard> = None;
    #[cfg(unix)]
    let mut unix_guard: Option<ForbiddenUnixPathGuard> = None;

    'mode_loop: loop {
        if ctx.cancel.is_cancelled() {
            break 'mode_loop;
        }

        // Reserve TCP/UDS DialGuard slot upfront (idempotent across mode switches).
        match &ctx.spec.bind {
            ConnectBindTarget::Tcp(addr) => {
                if tcp_guard.is_none() {
                    match ClaimedConnectTcpGuard::try_claim(Arc::clone(&ctx.inner), *addr) {
                        Ok(g) => tcp_guard = Some(g),
                        Err(err) => {
                            warn!(
                                pen = %ctx.pen_slug,
                                connect = %ctx.spec.name,
                                bind = %addr,
                                %err,
                                "persistent connect TCP port claim failed; retrying in 30s"
                            );
                            shared.set_state("bind_error", Some("bind_error"));
                            if let Some(tx) = ctx.ready_tx.take() {
                                let _ = tx.send(());
                            }
                            tokio::select! {
                                biased;
                                _ = ctx.cancel.cancelled() => break 'mode_loop,
                                _ = tokio::time::sleep(ctx.timings.bind_error_retry_interval) => continue 'mode_loop,
                            }
                        }
                    }
                }
            }
            ConnectBindTarget::Unix(path) => {
                #[cfg(unix)]
                if unix_guard.is_none() {
                    match ctx
                        .dial_guard
                        .check_unix_socket_path_static(path)
                        .map_err(anyhow::Error::from)
                        .and_then(|()| {
                            ctx.dial_guard
                                .try_register_forbidden_unix_path(path.clone())
                                .map_err(anyhow::Error::from)
                        }) {
                        Ok(g) => unix_guard = Some(g),
                        Err(err) => {
                            warn!(
                                pen = %ctx.pen_slug,
                                connect = %ctx.spec.name,
                                bind = %path.display(),
                                %err,
                                "persistent connect UDS DialGuard claim failed; retrying in 30s"
                            );
                            shared.set_state("bind_error", Some("bind_error"));
                            if let Some(tx) = ctx.ready_tx.take() {
                                let _ = tx.send(());
                            }
                            tokio::select! {
                                biased;
                                _ = ctx.cancel.cancelled() => break 'mode_loop,
                                _ = tokio::time::sleep(ctx.timings.bind_error_retry_interval) => continue 'mode_loop,
                            }
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = path;
                    shared.set_state("bind_error", Some("bind_error"));
                    if let Some(tx) = ctx.ready_tx.take() {
                        let _ = tx.send(());
                    }
                    break 'mode_loop;
                }
            }
        }

        // If the target service is already resolved as UDP/TCP+UDP (`ConnectAlpn::Game`) on a
        // loopback TCP bind, dispatch directly into `GameClientTunnel` mode!
        if let ConnectBindTarget::Tcp(bind_addr) = ctx.spec.bind
            && matches!(
                shared.evaluate_connect_resolution(),
                ConnectResolution::Ready(ref p) if p.alpn == ConnectAlpn::Game
            )
        {
            run_persistent_game_connect_mode(&shared, &mut ctx, bind_addr).await;
            continue 'mode_loop;
        }

        // Phase 1: Permanent local TCP/UDS bind for `ALPN_STREAM` (with isolated `bind_error` + 30s retry, `RT-7`).
        let bound_listener = loop {
            if ctx.cancel.is_cancelled() {
                break 'mode_loop;
            }

            let bind_res: anyhow::Result<BoundConnectListener> = match &ctx.spec.bind {
                ConnectBindTarget::Tcp(addr) => match TcpListener::bind(*addr).await {
                    Ok(listener) => {
                        let bound_addr = listener.local_addr().unwrap_or(*addr);
                        Ok(BoundConnectListener::Tcp {
                            listener,
                            bound_addr,
                        })
                    }
                    Err(err) => Err(err.into()),
                },
                ConnectBindTarget::Unix(path) => {
                    #[cfg(unix)]
                    {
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
                                Ok(BoundConnectListener::Unix {
                                    listener,
                                    expected_uid,
                                    _unlink_guard: unlink_guard,
                                })
                            }
                            Ok(Err(err)) => Err(err),
                            Err(err) => Err(anyhow::anyhow!("unix bind task panicked: {err}")),
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = path;
                        Err(anyhow::anyhow!(
                            "Unix domain socket connect binds are not supported on this platform"
                        ))
                    }
                }
            };

            match bind_res {
                Ok(listener) => {
                    match shared.evaluate_connect_resolution() {
                        ConnectResolution::Ready(p) => {
                            shared.sync_entry_metadata(&p);
                            shared.set_state("idle", None);
                        }
                        ConnectResolution::Denied { reason, .. } => {
                            shared.set_state("denied", Some(reason));
                        }
                        ConnectResolution::Unavailable { reason } => {
                            shared.set_state("idle", Some(reason));
                        }
                    }
                    if let Some(tx) = ctx.ready_tx.take() {
                        let _ = tx.send(());
                    }
                    info!(
                        pen = %ctx.pen_slug,
                        connect = %ctx.spec.name,
                        service = %ctx.spec.service,
                        bind = %ctx.spec.bind.display_string(),
                        "bound persistent ALPN_STREAM connect listener (lazy connect)"
                    );
                    break listener;
                }
                Err(err) => {
                    warn!(
                        pen = %ctx.pen_slug,
                        connect = %ctx.spec.name,
                        bind = %ctx.spec.bind.display_string(),
                        %err,
                        "persistent connect bind failed; isolating into bind_error and retrying in 30s"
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
                            _ = ctx.cancel.cancelled() => break 'mode_loop,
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
        let mut switch_to_game_mode = false;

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
                    match shared.evaluate_connect_resolution() {
                        ConnectResolution::Denied { reason, .. } => {
                            shared.enforce_layer0_denied(reason).await;
                        }
                        ConnectResolution::Unavailable { reason } => {
                            let is_denied = shared
                                .entries
                                .get(&shared.spec.name)
                                .is_some_and(|e| e.state == "denied");
                            if is_denied {
                                shared.set_state("idle", Some(reason));
                            }
                        }
                        ConnectResolution::Ready(policy) => {
                            shared.sync_entry_metadata(&policy);
                            if policy.alpn == ConnectAlpn::Game
                                && matches!(ctx.spec.bind, ConnectBindTarget::Tcp(_))
                            {
                                // Host switched service to UDP/TCP+UDP: release TcpListener and
                                // transition cleanly into GameClientTunnel mode!
                                switch_to_game_mode = true;
                                break;
                            }
                            {
                                let mut pool = shared.pool.lock().await;
                                // If direct_only tightened (`false -> true`) on a relayed conn, or
                                // host_peer_id changed, immediately drop the stale cached conn.
                                let must_drop = pool.conn.as_ref().is_some_and(|c| {
                                    pool.conn_peer_id != Some(policy.host_peer_id)
                                        || (policy.direct_only && c.is_relayed())
                                });
                                if must_drop {
                                    let prev_cancel = std::mem::replace(
                                        &mut pool.streams_cancel,
                                        CancellationToken::new(),
                                    );
                                    prev_cancel.cancel();
                                    if let Some(old) = pool.conn.take() {
                                        old.close(b"connect policy changed");
                                    }
                                    pool.conn_peer_id = None;
                                }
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
                                pool.conn_peer_id = None;
                                Some((dead, false))
                            } else if pool.active_streams == 0
                                && pool
                                    .last_idle_since
                                    .is_some_and(|since| since.elapsed() >= shared.timings.idle_conn_close_after)
                            {
                                let idle = pool.conn.take();
                                pool.conn_peer_id = None;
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
                            conn.close(b"connect idle timeout");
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
                accepted = accept_local_connect_client(&bound_listener), if next_permit.is_some() => {
                    match accepted {
                        Ok(client) => {
                            let permit = next_permit.take().expect("guarded by is_some()");
                            let shared_c = Arc::clone(&shared);
                            let connect_cancel = ctx.cancel.clone();
                            active_conns.spawn(async move {
                                let _permit = permit;
                                handle_persistent_connect_client(client, shared_c, connect_cancel).await;
                            });
                        }
                        Err(err) => {
                            debug!(connect = %shared.spec.name, %err, "persistent connect local accept error");
                        }
                    }
                }
            }
        }

        drop(next_permit);
        {
            let mut pool = shared.pool.lock().await;
            let prev = std::mem::replace(&mut pool.streams_cancel, CancellationToken::new());
            prev.cancel();
            if let Some(conn) = pool.conn.take() {
                conn.close(b"persistent connect stopped");
            }
            pool.conn_peer_id = None;
        }
        active_conns.shutdown().await;
        drop(bound_listener);

        if switch_to_game_mode && !ctx.cancel.is_cancelled() {
            continue 'mode_loop;
        }
        break 'mode_loop;
    }

    if let Some(tx) = ctx.ready_tx.take() {
        let _ = tx.send(());
    }
    finalize_stopped_connect(&shared, &ctx.stop_reason).await;
    drop(tcp_guard);
    #[cfg(unix)]
    drop(unix_guard);
}

async fn finalize_stopped_connect(
    shared: &Arc<ConnectSharedState>,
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

async fn accept_local_connect_client(
    listener: &BoundConnectListener,
) -> std::io::Result<AcceptedLocalClient> {
    match listener {
        BoundConnectListener::Tcp {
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
        BoundConnectListener::Unix {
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

/// Handles one locally accepted TCP or Unix socket connection on a persistent `ALPN_STREAM` connect.
///
/// Security invariant (`RT-7`): ALWAYS executes local peer-UID verification AND HTTP/1.1
/// CSRF/framing validation (when host advertises `http_identity`) OR raw-TCP HTTP/h2c prefix
/// checking (in raw TCP mode) **BEFORE** checking remote Layer-0/QUIC state or returning
/// `503 Service Unavailable`.
async fn handle_persistent_connect_client(
    client: AcceptedLocalClient,
    shared: Arc<ConnectSharedState>,
    connect_cancel: CancellationToken,
) {
    let http_mode = shared.resolved_http_mode();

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
                debug!(%peer_addr, %bound_addr, "rejected loopback persistent connect TCP peer");
                return;
            }

            let (mut local_read, mut local_write) = stream.into_split();

            // 2. Mandatory HTTP CSRF / raw-TCP HTTP-prefix validation BEFORE touching remote or 503 (`RT-7`).
            enum TcpLocalStart {
                Raw(Vec<u8>),
                Http1(ValidatedHttp1Request),
            }

            let start = if http_mode {
                let outcome = tokio::select! {
                    biased;
                    _ = connect_cancel.cancelled() => return,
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
                        debug!(%peer_addr, %bound_addr, reason, "blocked malformed HTTP request before remote connect");
                        write_http_response_and_close(
                            &mut local_write,
                            HTTP_400_BAD_REQUEST_RESPONSE,
                        )
                        .await;
                        return;
                    }
                    HttpHeadInspectOutcome::Forbidden(reason) => {
                        debug!(%peer_addr, %bound_addr, reason, "blocked CSRF/Host HTTP request before remote connect");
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
                    _ = connect_cancel.cancelled() => return,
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
                shared.open_lazy_stream(&connect_cancel).await
            else {
                if http_mode {
                    write_http_response_and_close(
                        &mut local_write,
                        HTTP_503_SERVICE_UNAVAILABLE_RESPONSE,
                    )
                    .await;
                }
                return;
            };

            let combined_cancel = connect_cancel.child_token();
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
                debug!("rejected persistent connect Unix socket peer with mismatched UID");
                return;
            }

            let (mut local_read, mut local_write) = stream.into_split();

            // 2. When host advertises `http_identity` on a Unix socket connect (`Sec P1-4`),
            //    enforce strict HTTP/1.1 head & loopback-only Host validation BEFORE remote or 503.
            let validated_http = if http_mode {
                let outcome = tokio::select! {
                    biased;
                    _ = connect_cancel.cancelled() => return,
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
                        debug!(reason, "blocked malformed HTTP UDS request before remote connect");
                        write_http_response_and_close(
                            &mut local_write,
                            HTTP_400_BAD_REQUEST_RESPONSE,
                        )
                        .await;
                        return;
                    }
                    HttpHeadInspectOutcome::Forbidden(reason) => {
                        debug!(reason, "blocked CSRF/Host HTTP UDS request before remote connect");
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

            // 3. Lazy-connect / open bound remote stream.
            let Ok((send, recv, _active_guard, direct_loss, streams_cancel)) =
                shared.open_lazy_stream(&connect_cancel).await
            else {
                if http_mode {
                    write_http_response_and_close(
                        &mut local_write,
                        HTTP_503_SERVICE_UNAVAILABLE_RESPONSE,
                    )
                    .await;
                }
                return;
            };

            let combined_cancel = connect_cancel.child_token();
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
    fn short_connect_and_service_slug_errors_omit_udp_framing_prefix() {
        let own_pk = sample_pk();
        let remote_pk = sample_pk();
        let dg = DialGuard::new();

        let bad_name = LocalConnectSpec::tcp(
            "d1",
            "api",
            Some(remote_pk.to_hex()),
            "127.0.0.1:19090".parse().unwrap(),
        );
        let name_err = bad_name.validate(&own_pk, &dg).unwrap_err().to_string();
        assert_eq!(
            name_err,
            "invalid connect name \"d1\": stream service slug must be 3..=32 chars, got 2"
        );
        assert!(!name_err.contains("UDP framing error:"));

        let bad_svc = LocalConnectSpec::tcp(
            "web",
            "s1",
            Some(remote_pk.to_hex()),
            "127.0.0.1:19090".parse().unwrap(),
        );
        let svc_err = bad_svc.validate(&own_pk, &dg).unwrap_err().to_string();
        assert_eq!(
            svc_err,
            "invalid connect service \"s1\": stream service slug must be 3..=32 chars, got 2"
        );
        assert!(!svc_err.contains("UDP framing error:"));
    }

    #[test]
    fn connects_file_roundtrip_strict_io_and_validation_invariants() {
        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let dir = std::env::temp_dir().join(format!("hm-connects-io-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = dir.join("connects.json");
        assert!(
            LocalConnectsFile::load_from_file_optional(&path)
                .unwrap()
                .is_none()
        );

        let own_pk = sample_pk();
        let remote_pk = sample_pk();
        let dg = DialGuard::new().with_forbidden_unix_prefixes(vec![dir.join("state")]);

        // Roundtrip valid TCP (both explicit peer_id and TOFU peer_id = None) + UDS on Unix.
        let mut file = LocalConnectsFile::empty();
        file.upsert_connect(LocalConnectSpec::tcp(
            "api-tcp",
            "api",
            Some(remote_pk.to_hex().to_uppercase()),
            "127.0.0.1:19090".parse().unwrap(),
        ));
        file.upsert_connect(LocalConnectSpec::tcp(
            "tofu-svc",
            "ollama",
            None,
            "127.0.0.1:19095".parse().unwrap(),
        ));
        let uds_path = dir.join("egress").join("tickets.sock");
        #[cfg(unix)]
        file.upsert_connect(LocalConnectSpec::unix(
            "tickets",
            "tickets",
            None,
            uds_path.display().to_string(),
        ));
        file.save_to_file(&path).unwrap();

        let loaded = LocalConnectsFile::load_from_file_optional(&path)
            .unwrap()
            .expect("connects.json exists");
        let validated = loaded.validate_entries(&own_pk, &dg).unwrap();
        #[cfg(unix)]
        assert_eq!(validated.len(), 3);
        #[cfg(not(unix))]
        {
            assert_eq!(validated.len(), 2);
            assert!(
                LocalConnectSpec::unix(
                    "tickets",
                    "tickets",
                    Some(remote_pk.to_hex()),
                    uds_path.display().to_string(),
                )
                .validate(&own_pk, &dg)
                .is_err(),
                "bind_unix persistent connect must fail closed on non-Unix platforms"
            );
        }

        // Unknown fields (including retired http_mode / allow_relay) rejected fail-closed.
        let with_unknown = format!(
            r#"{{"version":1,"connects":[{{"name":"api","service":"api","peer_id":"{}","bind_tcp":"127.0.0.1:19090","http_mode":true}}]}}"#,
            remote_pk.to_hex()
        );
        assert!(serde_json::from_str::<LocalConnectsFile>(&with_unknown).is_err());

        // Port 0 and privileged port < 1024 rejected.
        for bad_port in [0u16, 22, 80, 1023] {
            let bad = LocalConnectSpec::tcp(
                "badport",
                "api",
                Some(remote_pk.to_hex()),
                SocketAddr::from(([127, 0, 0, 1], bad_port)),
            );
            assert!(
                bad.validate(&own_pk, &dg).is_err(),
                "port {bad_port} must be rejected"
            );
        }

        // Self-peer rejected.
        let self_connect = LocalConnectSpec::tcp(
            "self-d",
            "api",
            Some(own_pk.to_hex()),
            "127.0.0.1:19091".parse().unwrap(),
        );
        assert!(self_connect.validate(&own_pk, &dg).is_err());

        // unix:// URL rejected, both bind_tcp and bind_unix rejected, neither rejected.
        assert!(
            LocalConnectSpec::unix("u", "api", Some(remote_pk.to_hex()), "unix:///tmp/a.sock")
                .validate(&own_pk, &dg)
                .is_err()
        );
        let mut both = LocalConnectSpec::tcp(
            "both",
            "api",
            Some(remote_pk.to_hex()),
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
            let in_state = LocalConnectSpec::unix(
                "sneaky",
                "api",
                Some(remote_pk.to_hex()),
                dir.join("state").join("x.sock").display().to_string(),
            );
            assert!(in_state.validate(&own_pk, &dg).is_err());
        }

        // Exceeding MAX_PERSISTENT_CONNECTS_PER_PEN (32) rejected.
        let too_many: Vec<LocalConnectSpec> = (0..=MAX_PERSISTENT_CONNECTS_PER_PEN)
            .map(|i| {
                LocalConnectSpec::tcp(
                    format!("conn-{i:02}"),
                    "api",
                    None,
                    format!("127.0.0.1:{}", 20000 + i).parse().unwrap(),
                )
            })
            .collect();
        assert!(
            LocalConnectsFile::new(too_many)
                .validate_entries(&own_pk, &dg)
                .is_err()
        );

        // Strict 0600 | O_NOFOLLOW checks on disk.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(LocalConnectsFile::load_from_file_optional(&path).is_err());
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let link = dir.join("connects-link.json");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(LocalConnectsFile::load_from_file_optional(&link).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn connect_event_damper_coalesces_flaps_dedups_and_bypasses_for_terminal_states() {
        let mut damper = ConnectEventDamper::new(Duration::from_secs(1));
        let t0 = Instant::now();

        // First transition emits immediately.
        assert_eq!(
            damper.record("idle", None, t0),
            Some(("idle".to_owned(), None))
        );
        // Identical duplicate suppressed.
        assert_eq!(
            damper.record("idle", None, t0 + Duration::from_millis(10)),
            None
        );

        // Rapid flaps within 1s are damped (coalesced into latest pending).
        assert_eq!(
            damper.record(
                "reconnecting",
                Some("remote_closed"),
                t0 + Duration::from_millis(100)
            ),
            None
        );
        assert!(damper.next_flush_deadline().is_some());
        assert_eq!(
            damper.record("connected", None, t0 + Duration::from_millis(200)),
            None
        );
        assert_eq!(
            damper.record(
                "reconnecting",
                Some("direct_loss"),
                t0 + Duration::from_millis(300)
            ),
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
            damper.record(
                "denied",
                Some("peer_revoked"),
                t1 + Duration::from_millis(250)
            ),
            Some(("denied".to_owned(), Some("peer_revoked".to_owned())))
        );
        assert_eq!(
            damper.record(
                "stopped",
                Some("pen_revoked"),
                t1 + Duration::from_millis(260)
            ),
            Some(("stopped".to_owned(), Some("pen_revoked".to_owned())))
        );
        // Duplicate terminal state is still suppressed.
        assert_eq!(
            damper.record(
                "stopped",
                Some("pen_revoked"),
                t1 + Duration::from_millis(270)
            ),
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

        let mut ep_cfg = PenEndpointConfig::new(*gid.as_bytes(), *local_sk.as_bytes(), Vec::new());
        ep_cfg.allow_relay_disabled = true;
        ep_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        let endpoint = ManagedPenEndpoint::bind(ep_cfg).await.unwrap();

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
        let state_dir = std::env::temp_dir().join(format!("hm-conn-p03-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&state_dir).unwrap();
        let inner = DaemonInner::new_for_test(state_dir.clone());

        let entries = Arc::new(DashMap::new());
        entries.insert(
            "ollama".to_owned(),
            ConnectListEntry {
                pen_slug: "lab".to_owned(),
                group_id: gid.to_hex(),
                name: "ollama".to_owned(),
                service: "ollama".to_owned(),
                peer_id: remote_pk.to_hex(),
                proto: "tcp".to_owned(),
                bind: "127.0.0.1:19434".to_owned(),
                state: "idle".to_owned(),
                last_error_reason: None,
                persistent: true,
                http_mode: false,
                direct_only: true,
            },
        );

        let shared = Arc::new(ConnectSharedState {
            spec: ValidatedConnectSpec {
                name: "ollama".to_owned(),
                service: "ollama".to_owned(),
                peer_id: Some(remote_pk),
                peer_id_hex: Some(remote_pk.to_hex()),
                bind: ConnectBindTarget::Tcp("127.0.0.1:19434".parse().unwrap()),
            },
            pen_slug: "lab".to_owned(),
            group_id: gid,
            own_device_pubkey: local_sk.public_key(),
            endpoint: Arc::clone(&endpoint),
            routes: Arc::clone(&routes),
            routes_version: routes_version.clone(),
            pen_cancel: pen_cancel.clone(),
            inner,
            event_bus: DaemonEventBus::new(),
            allow_insecure_http: true,
            timings: ConnectSupervisorTimings::default(),
            entries: Arc::clone(&entries),
            pool: Mutex::new(ConnectConnPool::new()),
            connect_lock: Mutex::new(()),
            damper: std::sync::Mutex::new(ConnectEventDamper::new(Duration::from_millis(10))),
            sleep_detector: std::sync::Mutex::new(SleepWakeDetector::default()),
            state_notify: tokio::sync::Notify::new(),
        });

        let connect_cancel = pen_cancel.child_token();
        let started = Instant::now();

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

        let res = shared.open_lazy_stream(&connect_cancel).await;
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
    async fn fric024_connect_supervisor_sets_relay_handshake_timeout_not_direct_loss_on_handshake_timeout()
    {
        use hogman_net::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};

        hogman_net::ensure_crypto_provider();
        let gid = GroupId::generate().unwrap();
        let local_sk = Ed25519SecretKey::generate().unwrap();
        let remote_sk = Ed25519SecretKey::generate().unwrap();
        let remote_pk = remote_sk.public_key();

        let mut ep_cfg = PenEndpointConfig::new(*gid.as_bytes(), *local_sk.as_bytes(), Vec::new());
        ep_cfg.allow_relay_disabled = true;
        ep_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        let endpoint = ManagedPenEndpoint::bind(ep_cfg).await.unwrap();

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
        let state_dir = std::env::temp_dir().join(format!("hm-conn-fric024-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&state_dir).unwrap();
        let inner = DaemonInner::new_for_test(state_dir.clone());

        let entries = Arc::new(DashMap::new());
        entries.insert(
            "ollama".to_owned(),
            ConnectListEntry {
                pen_slug: "lab".to_owned(),
                group_id: gid.to_hex(),
                name: "ollama".to_owned(),
                service: "ollama".to_owned(),
                peer_id: remote_pk.to_hex(),
                proto: "tcp".to_owned(),
                bind: "127.0.0.1:19435".to_owned(),
                state: "idle".to_owned(),
                last_error_reason: None,
                persistent: true,
                http_mode: false,
                direct_only: true,
            },
        );

        let timings = ConnectSupervisorTimings {
            connect_timeout: Some(Duration::from_millis(200)),
            ..Default::default()
        };

        let shared = Arc::new(ConnectSharedState {
            spec: ValidatedConnectSpec {
                name: "ollama".to_owned(),
                service: "ollama".to_owned(),
                peer_id: Some(remote_pk),
                peer_id_hex: Some(remote_pk.to_hex()),
                bind: ConnectBindTarget::Tcp("127.0.0.1:19435".parse().unwrap()),
            },
            pen_slug: "lab".to_owned(),
            group_id: gid,
            own_device_pubkey: local_sk.public_key(),
            endpoint: Arc::clone(&endpoint),
            routes: Arc::clone(&routes),
            routes_version,
            pen_cancel: pen_cancel.clone(),
            inner,
            event_bus: DaemonEventBus::new(),
            allow_insecure_http: true,
            timings,
            entries: Arc::clone(&entries),
            pool: Mutex::new(ConnectConnPool::new()),
            connect_lock: Mutex::new(()),
            damper: std::sync::Mutex::new(ConnectEventDamper::new(Duration::from_millis(10))),
            sleep_detector: std::sync::Mutex::new(SleepWakeDetector::default()),
            state_notify: tokio::sync::Notify::new(),
        });

        let connect_cancel = pen_cancel.child_token();
        let res = shared.open_lazy_stream(&connect_cancel).await;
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

    #[tokio::test]
    async fn v0215_connect_resolution_enforces_tofu_pin_and_rejects_udp_on_unix_socket() {
        use hogman_net::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};

        hogman_net::ensure_crypto_provider();
        let gid = GroupId::generate().unwrap();
        let local_sk = Ed25519SecretKey::generate().unwrap();
        let host_a = Ed25519SecretKey::generate().unwrap().public_key();
        let host_b = Ed25519SecretKey::generate().unwrap().public_key();

        let mut ep_cfg = PenEndpointConfig::new(*gid.as_bytes(), *local_sk.as_bytes(), Vec::new());
        ep_cfg.allow_relay_disabled = true;
        ep_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        let endpoint = ManagedPenEndpoint::bind(ep_cfg).await.unwrap();

        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let state_dir = std::env::temp_dir().join(format!("hm-conn-tofu-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&state_dir).unwrap();
        let inner = DaemonInner::new_for_test(state_dir.clone());

        let mut table = LivePenRouteTable::default();
        table.active_members.insert(host_a);
        table.active_members.insert(host_b);
        table.active_hosts.insert(host_a);
        table.active_hosts.insert(host_b);
        table.resolved_connect_services.push(ResolvedConnectService {
            slug: "valh".to_owned(),
            host_peer_id: host_a,
            host_handle: Some("alice".to_owned()),
            host_device_name: Some("srv-a".to_owned()),
            alpn: ConnectAlpn::Game,
            proto: DagGameProtocol::Udp,
            game_fqdn: Some("valh--lab.p.example".to_owned()),
            default_port: Some(2456),
            http_identity: false,
            direct_only: true,
            local_owned: false,
        });
        let routes = Arc::new(RwLock::new(table));
        let (routes_version, _rx) = watch::channel(0u64);
        let pen_cancel = CancellationToken::new();

        // 1. UDP listener paired with Unix socket bind -> fail closed `udp_unix_unsupported`.
        let shared_unix = ConnectSharedState {
            spec: ValidatedConnectSpec {
                name: "valh".to_owned(),
                service: "valh".to_owned(),
                peer_id: None,
                peer_id_hex: None,
                bind: ConnectBindTarget::Unix(PathBuf::from("/tmp/valh.sock")),
            },
            pen_slug: "lab".to_owned(),
            group_id: gid,
            own_device_pubkey: local_sk.public_key(),
            endpoint: Arc::clone(&endpoint),
            routes: Arc::clone(&routes),
            routes_version: routes_version.clone(),
            pen_cancel: pen_cancel.clone(),
            inner: Arc::clone(&inner),
            event_bus: DaemonEventBus::new(),
            allow_insecure_http: true,
            timings: ConnectSupervisorTimings::default(),
            entries: Arc::new(DashMap::new()),
            pool: Mutex::new(ConnectConnPool::new()),
            connect_lock: Mutex::new(()),
            damper: std::sync::Mutex::new(ConnectEventDamper::default()),
            sleep_detector: std::sync::Mutex::new(SleepWakeDetector::default()),
            state_notify: tokio::sync::Notify::new(),
        };
        assert!(matches!(
            shared_unix.evaluate_connect_resolution(),
            ConnectResolution::Denied {
                reason: "udp_unix_unsupported",
                ..
            }
        ));

        // 2. TCP bind resolves UDP service as `ConnectAlpn::Game`, `needs_tofu_pin = true`.
        let shared_tcp = ConnectSharedState {
            spec: ValidatedConnectSpec {
                name: "valh".to_owned(),
                service: "valh".to_owned(),
                peer_id: None,
                peer_id_hex: None,
                bind: ConnectBindTarget::Tcp("127.0.0.1:2456".parse().unwrap()),
            },
            pen_slug: "lab".to_owned(),
            group_id: gid,
            own_device_pubkey: local_sk.public_key(),
            endpoint: Arc::clone(&endpoint),
            routes: Arc::clone(&routes),
            routes_version,
            pen_cancel,
            inner,
            event_bus: DaemonEventBus::new(),
            allow_insecure_http: true,
            timings: ConnectSupervisorTimings::default(),
            entries: Arc::new(DashMap::new()),
            pool: Mutex::new(ConnectConnPool::new()),
            connect_lock: Mutex::new(()),
            damper: std::sync::Mutex::new(ConnectEventDamper::default()),
            sleep_detector: std::sync::Mutex::new(SleepWakeDetector::default()),
            state_notify: tokio::sync::Notify::new(),
        };
        match shared_tcp.evaluate_connect_resolution() {
            ConnectResolution::Ready(p) => {
                assert_eq!(p.host_peer_id, host_a);
                assert_eq!(p.alpn, ConnectAlpn::Game);
                assert_eq!(p.proto, DagGameProtocol::Udp);
                assert!(p.needs_tofu_pin);
            }
            other => panic!("expected Ready(Game/Udp), got {other:?}"),
        }

        // 3. Pin host_a, then replace advertiser with host_b -> fail closed `host_changed`!
        {
            let mut tbl = routes.write().unwrap();
            tbl.pinned_stream_hosts.insert("valh".to_owned(), host_a);
            tbl.resolved_connect_services[0].host_peer_id = host_b;
        }
        assert!(matches!(
            shared_tcp.evaluate_connect_resolution(),
            ConnectResolution::Denied {
                reason: "host_changed",
                ..
            }
        ));

        endpoint.shutdown().await;
        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
