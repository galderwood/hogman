//! Per-pen persistent unified connect specification (`<state_dir>/pens/<gid_hex>/connects.json`),
//! lazy on-demand [`ConnectSupervisor`] backed by the shared [`super::stream_pool::PenStreamPool`]
//! and [`crate::stream_forward::LocalBindForwarder`] (for TCP/HTTP-identity) plus dedicated
//! 1-connection-per-service Direct-Only UDP/TCP+UDP via [`StreamUdpTunnel`], with dynamic
//! framing/transport auto-detection from verified TOFU-pinned `SignedHostShares`, per-connect
//! flap-damped host-only [`DaemonEvent::DialStateChanged`] emitter, and live ephemeral connect
//! tracking (`RT-1`, `RT-2`, `RT-5`, `RT-6`, `RT-7`, `RT-8`, `RUN-023`).

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::bail;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, OwnedSemaphorePermit, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use hogman_dag::{Ed25519PublicKey, GroupId, StreamProto};
use hogman_hostd::config::{
    read_strict_owner_file, read_strict_owner_file_optional, write_strict_owner_file,
};
#[cfg(unix)]
use hogman_hostd::ssrf::ForbiddenUnixPathGuard;
use hogman_hostd::ssrf::{DialGuard, unmap_ip};
#[cfg(unix)]
use hogman_hostd::unix_sock::validate_unix_socket_path;
use hogman_net::endpoint::ManagedPenEndpoint;
use hogman_net::stream::{
    STREAM_DIRECT_BARRIER_TIMEOUT, STREAM_RELAYED_CONNECT_TIMEOUT, validate_stream_service_slug,
};
use hogman_net::transport::PeerEndpointAddr;

use crate::ops::{ResolvedConnectService, format_short_device_fingerprint};
use crate::state::{ClientStore, validate_control_plane_url};
use crate::stream_forward::{
    DEFAULT_HOST_ACTIVITY_CHECK_INTERVAL, DEFAULT_UDP_CLIENT_IDLE_TIMEOUT, LiveHostActivityMonitor,
    LocalBindForwarder, LocalStreamOpenFuture, LocalStreamOpener, OpenedLocalForwardStream,
    StreamUdpTunnel, StreamUdpTunnelConfig,
};

use super::events::{DaemonEvent, DaemonEventBus};
use super::ipc::verify_pen_active_host_by_group_id;
use super::resolver::LivePenRouteTable;
use super::runtime::DaemonInner;
use super::stream_pool::{PenStreamError, PenStreamPool};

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

/// Initial exponential reconnect backoff after repeated UDP tunnel failures (`250 ms`, `PERF-005`).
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

fn is_false(v: &bool) -> bool {
    !*v
}

/// A single persistent connect specification in [`LocalConnectsFile`].
///
/// Transport protocol (`StreamProto` over unified `ALPN_STREAM`), HTTP-identity framing, and direct-only vs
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
    /// Optional flag advertising this persistent IPv4 loopback TCP connect (`127.0.0.1:<1024..=65535>`)
    /// as a standard SOCKS5 Browser Exit in read-only `hogman native-host` snapshots (`D-131`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub browser_exit: bool,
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
    pub browser_exit: bool,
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
            browser_exit: false,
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
            browser_exit: false,
        }
    }

    /// Sets the `browser_exit` flag on this connect specification.
    pub fn with_browser_exit(mut self, browser_exit: bool) -> Self {
        self.browser_exit = browser_exit;
        self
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

        if self.browser_exit {
            match (&self.bind_tcp, &self.bind_unix) {
                (Some(SocketAddr::V4(v4)), None)
                    if *v4.ip() == Ipv4Addr::LOCALHOST && v4.port() >= 1024 => {}
                _ => {
                    bail!(
                        "connect {:?} with browser_exit = true requires an IPv4 loopback bind_tcp 127.0.0.1:<1024..=65535> (IPv6 [::1], Unix sockets, and ports < 1024 are rejected)",
                        name
                    );
                }
            }
        }

        Ok(ValidatedConnectSpec {
            name,
            service,
            peer_id,
            peer_id_hex,
            bind,
            browser_exit: self.browser_exit,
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

/// Configurable timings for [`ConnectSupervisor`] (production defaults with test overrides).
#[derive(Debug, Clone, Copy)]
pub(super) struct ConnectSupervisorTimings {
    pub bind_error_retry_interval: Duration,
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

/// Live read-only projection of one `browser_exit = true` persistent connect
/// managed by [`ConnectSupervisor`] for [`crate::native_host::NativeHostSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LiveBrowserExitStatus {
    pub name: String,
    pub service: String,
    pub port: u16,
    pub up: bool,
    pub resolved_host_pubkey: Option<Ed25519PublicKey>,
}

/// Per-pen lazy-connect persistent unified supervisor (unified `ALPN_STREAM` for TCP via
/// [`PenStreamPool`] + [`LocalBindForwarder`], and dedicated Direct-Only UDP/TCP+UDP via
/// [`StreamUdpTunnel`], `RT-1`, `RT-2`, `RT-5`, `RT-6`, `RT-7`, `RT-8`, `RUN-023` C5).
pub(super) struct ConnectSupervisor {
    pen_slug: String,
    group_id: GroupId,
    own_device_pubkey: Ed25519PublicKey,
    endpoint: Arc<ManagedPenEndpoint>,
    routes: Arc<RwLock<LivePenRouteTable>>,
    routes_version: watch::Sender<u64>,
    pen_cancel: CancellationToken,
    stream_pool: Arc<PenStreamPool>,
    dial_guard: DialGuard,
    event_bus: DaemonEventBus,
    allow_insecure_http: bool,
    timings: ConnectSupervisorTimings,
    entries: Arc<DashMap<String, ConnectListEntry>>,
    browser_exits: Arc<DashMap<String, LiveBrowserExitStatus>>,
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
        stream_pool: Arc<PenStreamPool>,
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
            stream_pool,
            dial_guard,
            event_bus,
            allow_insecure_http,
            timings: ConnectSupervisorTimings::default(),
            entries: Arc::new(DashMap::new()),
            browser_exits: Arc::new(DashMap::new()),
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

    /// Returns a deterministic snapshot of all `browser_exit = true` connects managed for this pen.
    pub(super) fn live_browser_exits(&self) -> Vec<LiveBrowserExitStatus> {
        let mut out: Vec<LiveBrowserExitStatus> = self
            .browser_exits
            .iter()
            .map(|e| e.value().clone())
            .collect();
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

        let mut exit_topology_changed = false;
        let mut stopped_handles = Vec::with_capacity(to_stop_names.len());
        for name in to_stop_names {
            if let Some(handle) = managed.remove(&name) {
                if handle.spec.browser_exit {
                    exit_topology_changed = true;
                }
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
            self.browser_exits.remove(&name);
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
            if spec.browser_exit
                && let ConnectBindTarget::Tcp(SocketAddr::V4(v4)) = spec.bind
                && *v4.ip() == Ipv4Addr::LOCALHOST
                && v4.port() >= 1024
            {
                exit_topology_changed = true;
                self.browser_exits.insert(
                    spec.name.clone(),
                    LiveBrowserExitStatus {
                        name: spec.name.clone(),
                        service: spec.service.clone(),
                        port: v4.port(),
                        up: false,
                        resolved_host_pubkey: spec.peer_id,
                    },
                );
            }

            let task = tokio::spawn(run_managed_connect(ManagedConnectContext {
                spec: spec.clone(),
                pen_slug: self.pen_slug.clone(),
                group_id: self.group_id,
                own_device_pubkey: self.own_device_pubkey,
                endpoint: Arc::clone(&self.endpoint),
                routes: Arc::clone(&self.routes),
                routes_rx: self.routes_version.subscribe(),
                stream_pool: Arc::clone(&self.stream_pool),
                inner: Arc::clone(inner),
                dial_guard: self.dial_guard.clone(),
                event_bus: self.event_bus.clone(),
                allow_insecure_http: self.allow_insecure_http,
                timings: self.timings,
                entries: Arc::clone(&self.entries),
                browser_exits: Arc::clone(&self.browser_exits),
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

        if exit_topology_changed {
            inner.schedule_native_snapshot_publish();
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
            self.browser_exits.remove(&name);
        }
        self.browser_exits.clear();
    }
}

struct ManagedConnectContext {
    spec: ValidatedConnectSpec,
    pen_slug: String,
    group_id: GroupId,
    own_device_pubkey: Ed25519PublicKey,
    endpoint: Arc<ManagedPenEndpoint>,
    routes: Arc<RwLock<LivePenRouteTable>>,
    routes_rx: watch::Receiver<u64>,
    stream_pool: Arc<PenStreamPool>,
    inner: Arc<DaemonInner>,
    #[cfg_attr(not(unix), allow(dead_code))]
    dial_guard: DialGuard,
    event_bus: DaemonEventBus,
    allow_insecure_http: bool,
    timings: ConnectSupervisorTimings,
    entries: Arc<DashMap<String, ConnectListEntry>>,
    browser_exits: Arc<DashMap<String, LiveBrowserExitStatus>>,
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
    proto: StreamProto,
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

/// Shared runtime state between the connect supervisor loop and [`LocalBindForwarder`] tasks.
struct ConnectSharedState {
    spec: ValidatedConnectSpec,
    pen_slug: String,
    group_id: GroupId,
    own_device_pubkey: Ed25519PublicKey,
    routes: Arc<RwLock<LivePenRouteTable>>,
    stream_pool: Arc<PenStreamPool>,
    inner: Arc<DaemonInner>,
    event_bus: DaemonEventBus,
    allow_insecure_http: bool,
    timings: ConnectSupervisorTimings,
    entries: Arc<DashMap<String, ConnectListEntry>>,
    browser_exits: Arc<DashMap<String, LiveBrowserExitStatus>>,
    local_tcp_bound: AtomicBool,
    streams_cancel: std::sync::Mutex<CancellationToken>,
    last_policy: std::sync::Mutex<Option<(Ed25519PublicKey, bool)>>,
    damper: std::sync::Mutex<ConnectEventDamper>,
    state_notify: tokio::sync::Notify,
}

fn proto_wire_str(proto: StreamProto) -> &'static str {
    proto.as_str()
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
            proto: svc.proto,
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
                if self.spec.browser_exit {
                    if policy.proto.allows_udp() {
                        return ConnectResolution::Denied {
                            reason: "browser_exit_udp_unsupported",
                            peer_id_hex: Some(explicit_pk.to_hex()),
                        };
                    }
                    if policy.http_identity {
                        return ConnectResolution::Denied {
                            reason: "browser_exit_http_identity_unsupported",
                            peer_id_hex: Some(explicit_pk.to_hex()),
                        };
                    }
                }
                if policy.proto.allows_udp()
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
                proto: StreamProto::Tcp,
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
                if self.spec.browser_exit {
                    if policy.proto.allows_udp() {
                        return ConnectResolution::Denied {
                            reason: "browser_exit_udp_unsupported",
                            peer_id_hex: Some(pinned_pk.to_hex()),
                        };
                    }
                    if policy.http_identity {
                        return ConnectResolution::Denied {
                            reason: "browser_exit_http_identity_unsupported",
                            peer_id_hex: Some(pinned_pk.to_hex()),
                        };
                    }
                }
                if policy.proto.allows_udp()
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
                if self.spec.browser_exit {
                    if policy.proto.allows_udp() {
                        return ConnectResolution::Denied {
                            reason: "browser_exit_udp_unsupported",
                            peer_id_hex: Some(host_pk.to_hex()),
                        };
                    }
                    if policy.http_identity {
                        return ConnectResolution::Denied {
                            reason: "browser_exit_http_identity_unsupported",
                            peer_id_hex: Some(host_pk.to_hex()),
                        };
                    }
                }
                if policy.proto.allows_udp()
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

    fn sync_browser_exit_status(&self) {
        if !self.spec.browser_exit {
            return;
        }
        let ConnectBindTarget::Tcp(SocketAddr::V4(v4)) = self.spec.bind else {
            return;
        };
        if *v4.ip() != Ipv4Addr::LOCALHOST || v4.port() < 1024 {
            return;
        }
        let is_bound = self.local_tcp_bound.load(Ordering::Acquire);
        let entry_state_ok = self
            .entries
            .get(&self.spec.name)
            .is_some_and(|e| !matches!(e.state.as_str(), "bind_error" | "denied" | "stopped"));
        let (resolution_ok, resolved_host_pubkey) = match self.evaluate_connect_resolution() {
            ConnectResolution::Ready(p) if !p.proto.allows_udp() && !p.http_identity => {
                (true, Some(p.host_peer_id))
            }
            ConnectResolution::Denied { .. }
            | ConnectResolution::Unavailable { .. }
            | ConnectResolution::Ready(_) => (false, self.spec.peer_id),
        };
        let next = LiveBrowserExitStatus {
            name: self.spec.name.clone(),
            service: self.spec.service.clone(),
            port: v4.port(),
            up: is_bound && entry_state_ok && resolution_ok,
            resolved_host_pubkey,
        };
        let changed = self
            .browser_exits
            .get(&self.spec.name)
            .map(|cur| *cur != next)
            .unwrap_or(true);
        if changed {
            self.browser_exits.insert(self.spec.name.clone(), next);
            self.inner.schedule_native_snapshot_publish();
        }
    }

    fn set_state(&self, state: &str, reason: Option<&str>) {
        if let Some(mut entry) = self.entries.get_mut(&self.spec.name) {
            entry.state = state.to_owned();
            entry.last_error_reason = reason.map(ToOwned::to_owned);
        }
        self.sync_browser_exit_status();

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

    fn cancel_active_streams(&self) {
        let prev = std::mem::replace(
            &mut *self.streams_cancel.lock().unwrap_or_else(|e| e.into_inner()),
            CancellationToken::new(),
        );
        prev.cancel();
    }

    fn current_streams_cancel(&self) -> CancellationToken {
        self.streams_cancel
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Immediately cancels all active streams for this connect, evicts any pooled connection for
    /// this `(host, service)`, and transitions to `"denied"` (`peer_revoked` | `peer_not_host` |
    /// `host_changed` | `host_orphaned` | `ambiguous_host` | `udp_unix_unsupported`).
    fn enforce_layer0_denied(&self, reason: &'static str) {
        self.cancel_active_streams();
        if let Some((host_pk, _)) = self
            .last_policy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            self.stream_pool
                .evict_peer_service(host_pk, &self.spec.service, reason.as_bytes());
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

    /// Resolves the current verified TCP `http_identity` mode for this connect (used BEFORE
    /// touching the network in [`LocalBindForwarder`], preserving `RT-7`).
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

    /// Acquires or lazily connects via the shared [`PenStreamPool`] and opens one bound
    /// `ALPN_STREAM` bi-stream, implementing `RT-2` (uniform `Denied` does NOT kill cached conn
    /// or wedge connect), `RT-6` (transparent reconnect + sleep/wake invalidation), and `Sec P0-3`
    /// (TOCTOU-free revocation).
    async fn open_lazy_stream(
        &self,
        connect_cancel: &CancellationToken,
    ) -> Result<OpenedLocalForwardStream, ()> {
        // 1. Always verify Layer-0 authority + TOFU pin BEFORE touching the network (`RT-2`).
        let policy = match self.evaluate_connect_resolution() {
            ConnectResolution::Ready(p) => {
                if p.proto.allows_udp() {
                    return Err(());
                }
                if p.needs_tofu_pin && !self.persist_tofu_pin_if_needed(p.host_peer_id).await {
                    self.enforce_layer0_denied("host_changed");
                    return Err(());
                }
                self.sync_entry_metadata(&p);
                *p
            }
            ConnectResolution::Denied { reason, .. } => {
                self.enforce_layer0_denied(reason);
                return Err(());
            }
            ConnectResolution::Unavailable { reason } => {
                self.set_state("idle", Some(reason));
                return Err(());
            }
        };

        let expected_host = policy.host_peer_id;
        let allow_relay = !policy.direct_only;
        *self.last_policy.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((expected_host, allow_relay));

        let extra_direct_hints = self
            .inner
            .direct_hints
            .read()
            .expect("direct_hints lock poisoned")
            .get(&self.group_id)
            .and_then(|m| m.get(&expected_host))
            .cloned()
            .unwrap_or_default();

        let timeout = self.timings.connect_timeout.unwrap_or(if allow_relay {
            STREAM_RELAYED_CONNECT_TIMEOUT
        } else {
            STREAM_DIRECT_BARRIER_TIMEOUT
        });

        let streams_cancel = self.current_streams_cancel();
        let caller_cancel = connect_cancel.child_token();
        let cancel_bridge = caller_cancel.clone();
        let watch_streams = streams_cancel.clone();
        let bridge_task = tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = cancel_bridge.cancelled() => {}
                _ = watch_streams.cancelled() => cancel_bridge.cancel(),
            }
        });

        let res = self
            .stream_pool
            .open_stream_typed(
                expected_host,
                self.spec.service.clone(),
                allow_relay,
                timeout,
                extra_direct_hints,
                caller_cancel,
            )
            .await;
        bridge_task.abort();

        match res {
            Ok(opened) => {
                // Re-check TOFU/connect policy in case host pin changed mid-connect.
                match self.evaluate_connect_resolution() {
                    ConnectResolution::Ready(p) if p.host_peer_id == expected_host => {}
                    ConnectResolution::Denied { reason, .. } => {
                        self.enforce_layer0_denied(reason);
                        return Err(());
                    }
                    _ => {
                        self.enforce_layer0_denied("host_changed");
                        return Err(());
                    }
                }
                self.set_state("connected", None);

                struct AbortBridgeOnDrop(tokio::task::AbortHandle);
                impl Drop for AbortBridgeOnDrop {
                    fn drop(&mut self) {
                        self.0.abort();
                    }
                }

                let stream_cancel = streams_cancel.child_token();
                let fwd_cancel = stream_cancel.clone();
                let pool_peer_cancel = opened.cancel;
                let cancel_bridge = tokio::spawn(async move {
                    tokio::select! {
                        biased;
                        _ = fwd_cancel.cancelled() => {}
                        _ = pool_peer_cancel.cancelled() => fwd_cancel.cancel(),
                    }
                });

                Ok(OpenedLocalForwardStream {
                    send: opened.send,
                    recv: opened.recv,
                    cancel: stream_cancel,
                    direct_loss_cancel: Some(opened.direct_loss_cancel),
                    _guard: Box::new((opened._guard, AbortBridgeOnDrop(cancel_bridge.abort_handle()))),
                })
            }
            Err(PenStreamError::RemoteDenied) => {
                // `RT-2`: uniform Denied does NOT drop cached QUIC conn or wedge the connect!
                self.set_state("connected", Some("stream_denied"));
                Err(())
            }
            Err(PenStreamError::LocalDenied(_) | PenStreamError::Forbidden(_)) => {
                let reason = match self.evaluate_connect_resolution() {
                    ConnectResolution::Denied { reason, .. } => reason,
                    _ => "peer_revoked",
                };
                self.enforce_layer0_denied(reason);
                Err(())
            }
            Err(PenStreamError::DirectRequired { .. }) => {
                self.set_state("reconnecting", Some("direct_loss"));
                Err(())
            }
            Err(PenStreamError::Timeout(_)) => {
                self.set_state("reconnecting", Some("relay_handshake_timeout"));
                Err(())
            }
            Err(
                PenStreamError::Unavailable { .. }
                | PenStreamError::RateLimited { .. }
                | PenStreamError::BadRequest(_),
            ) => {
                self.set_state("reconnecting", Some("remote_closed"));
                Err(())
            }
        }
    }
}

impl LocalStreamOpener for ConnectSharedState {
    fn is_http_mode(&self) -> bool {
        self.resolved_http_mode()
    }

    fn open_stream<'a>(&'a self, cancel: CancellationToken) -> LocalStreamOpenFuture<'a> {
        Box::pin(async move { self.open_lazy_stream(&cancel).await.ok() })
    }
}

/// Runs a persistent Direct-Only UDP or TCP+UDP tunnel over unified `ALPN_STREAM` on
/// `bind_addr`, re-checking Layer-0 authority & TOFU pins on every route update and returning
/// cleanly if the service transitions back to TCP or if `ctx.cancel` fires.
async fn run_persistent_udp_connect_mode(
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
                if !p.proto.allows_udp() {
                    // Service switched back to TCP-only ALPN_STREAM; return to outer mode dispatcher.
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

        let proto = policy.proto;
        let tunnel_cfg = StreamUdpTunnelConfig {
            service: ctx.spec.service.clone(),
            gossip_entries_cbor: policy.gossip_cbor.clone(),
            host_addr: policy.peer_addr.clone(),
            proto,
            local_tcp_port: if proto.allows_tcp() {
                bind_addr.port()
            } else {
                0
            },
            local_udp_port: bind_addr.port(),
            advisory_default_port: None,
            auto_reconnect: true,
            client_addr: None,
            udp_client_idle_timeout: DEFAULT_UDP_CLIENT_IDLE_TIMEOUT,
        };

        let start_res = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return,
            res = StreamUdpTunnel::start_verified(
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
                    "started persistent Direct-Only ALPN_STREAM UDP connect tunnel"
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
                                    next.proto.allows_udp()
                                        && next.host_peer_id == host_pk
                                        && next.proto == policy.proto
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
                    "persistent ALPN_STREAM UDP connect failed; backing off"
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
        routes: Arc::clone(&ctx.routes),
        stream_pool: Arc::clone(&ctx.stream_pool),
        inner: Arc::clone(&ctx.inner),
        event_bus: ctx.event_bus.clone(),
        allow_insecure_http: ctx.allow_insecure_http,
        timings: ctx.timings,
        entries: Arc::clone(&ctx.entries),
        browser_exits: Arc::clone(&ctx.browser_exits),
        local_tcp_bound: AtomicBool::new(false),
        streams_cancel: std::sync::Mutex::new(CancellationToken::new()),
        last_policy: std::sync::Mutex::new(None),
        damper: std::sync::Mutex::new(ConnectEventDamper::new(ctx.timings.event_min_interval)),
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

        // If the target service is already resolved as UDP/TCP+UDP on a loopback bind,
        // dispatch directly into unified `ALPN_STREAM` `StreamUdpTunnel` mode!
        if let ConnectBindTarget::Tcp(bind_addr) = ctx.spec.bind
            && matches!(
                shared.evaluate_connect_resolution(),
                ConnectResolution::Ready(ref p) if p.proto.allows_udp()
            )
        {
            run_persistent_udp_connect_mode(&shared, &mut ctx, bind_addr).await;
            continue 'mode_loop;
        }

        // Phase 1: Permanent local TCP/UDS bind via shared `LocalBindForwarder` (with isolated
        // `bind_error` + 30s retry, `RT-7`).
        let forwarder = loop {
            if ctx.cancel.is_cancelled() {
                break 'mode_loop;
            }

            let opener: Arc<dyn LocalStreamOpener> = shared.clone();
            let bind_res: anyhow::Result<LocalBindForwarder> = match &ctx.spec.bind {
                ConnectBindTarget::Tcp(addr) => {
                    LocalBindForwarder::start_tcp(
                        *addr,
                        None,
                        opener,
                        Some(ctx.cancel.clone()),
                        |_| {},
                    )
                    .await
                }
                ConnectBindTarget::Unix(path) => {
                    #[cfg(unix)]
                    {
                        LocalBindForwarder::start_unix(
                            path,
                            &ctx.dial_guard,
                            true,
                            opener,
                            Some(ctx.cancel.clone()),
                        )
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = (path, opener);
                        Err(anyhow::anyhow!(
                            "Unix domain socket connect binds are not supported on this platform"
                        ))
                    }
                }
            };

            match bind_res {
                Ok(fwd) => {
                    shared.local_tcp_bound.store(true, Ordering::Release);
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
                    shared.sync_browser_exit_status();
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
                    break fwd;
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

        // Phase 2: Watch Layer-0 routes, damper flush deadlines, and housekeeping while
        // `LocalBindForwarder` serves accepted local clients on `PenStreamPool`.
        let mut housekeeping = tokio::time::interval(ctx.timings.housekeeping_tick);
        housekeeping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        housekeeping.tick().await;
        let mut switch_to_udp_mode = false;

        loop {
            let flush_deadline = shared.next_damper_deadline();
            tokio::select! {
                biased;
                _ = ctx.cancel.cancelled() => break,
                routes_changed = ctx.routes_rx.changed() => {
                    if routes_changed.is_err() {
                        break;
                    }
                    match shared.evaluate_connect_resolution() {
                        ConnectResolution::Denied { reason, .. } => {
                            shared.enforce_layer0_denied(reason);
                        }
                        ConnectResolution::Unavailable { reason } => {
                            let is_denied = shared
                                .entries
                                .get(&shared.spec.name)
                                .is_some_and(|e| e.state == "denied");
                            if is_denied {
                                shared.set_state("idle", Some(reason));
                            }
                            shared.sync_browser_exit_status();
                        }
                        ConnectResolution::Ready(policy) => {
                            shared.sync_entry_metadata(&policy);
                            if policy.proto.allows_udp()
                                && matches!(ctx.spec.bind, ConnectBindTarget::Tcp(_))
                            {
                                // Host switched service to UDP/TCP+UDP: release TcpListener and
                                // transition cleanly into StreamUdpTunnel mode!
                                switch_to_udp_mode = true;
                                break;
                            }
                            let next_allow_relay = !policy.direct_only;
                            let prev_policy = *shared
                                .last_policy
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            if let Some((prev_host, prev_allow_relay)) = prev_policy {
                                let host_changed = prev_host != policy.host_peer_id;
                                let direct_tightened = prev_allow_relay && !next_allow_relay;
                                if host_changed || direct_tightened {
                                    shared.cancel_active_streams();
                                    shared.stream_pool.evict_key(
                                        &(prev_host, shared.spec.service.clone(), prev_allow_relay),
                                        b"connect policy changed",
                                    );
                                }
                            }
                            shared
                                .stream_pool
                                .clear_negative_backoff(policy.host_peer_id);
                            let was_denied = shared
                                .entries
                                .get(&shared.spec.name)
                                .is_some_and(|e| e.state == "denied");
                            if was_denied {
                                shared.set_state("idle", None);
                            }
                            shared.sync_browser_exit_status();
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
                    shared.stream_pool.check_sleep_wake_and_invalidate().await;
                    let is_connected = shared
                        .entries
                        .get(&shared.spec.name)
                        .is_some_and(|e| e.state == "connected");
                    if is_connected
                        && let Some((host_pk, allow_relay)) = *shared
                            .last_policy
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                        && !shared.stream_pool.has_healthy_cached_conn(&(
                            host_pk,
                            shared.spec.service.clone(),
                            allow_relay,
                        ))
                    {
                        shared.set_state("idle", None);
                    }
                }
            }
        }

        shared.cancel_active_streams();
        shared.local_tcp_bound.store(false, Ordering::Release);
        shared.sync_browser_exit_status();
        forwarder.shutdown().await;

        if switch_to_udp_mode && !ctx.cancel.is_cancelled() {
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

        let stream_pool = PenStreamPool::new(
            gid,
            "lab".to_owned(),
            local_sk.public_key(),
            Arc::clone(&endpoint),
            Arc::clone(&routes),
            routes_version.clone(),
            pen_cancel.clone(),
            true,
        );

        let shared = Arc::new(ConnectSharedState {
            spec: ValidatedConnectSpec {
                name: "ollama".to_owned(),
                service: "ollama".to_owned(),
                peer_id: Some(remote_pk),
                peer_id_hex: Some(remote_pk.to_hex()),
                bind: ConnectBindTarget::Tcp("127.0.0.1:19434".parse().unwrap()),
                browser_exit: false,
            },
            pen_slug: "lab".to_owned(),
            group_id: gid,
            own_device_pubkey: local_sk.public_key(),
            routes: Arc::clone(&routes),
            stream_pool: Arc::clone(&stream_pool),
            inner,
            event_bus: DaemonEventBus::new(),
            allow_insecure_http: true,
            timings: ConnectSupervisorTimings::default(),
            entries: Arc::clone(&entries),
            browser_exits: Arc::new(DashMap::new()),
            local_tcp_bound: AtomicBool::new(false),
            streams_cancel: std::sync::Mutex::new(CancellationToken::new()),
            last_policy: std::sync::Mutex::new(None),
            damper: std::sync::Mutex::new(ConnectEventDamper::new(Duration::from_millis(10))),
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
        assert_eq!(
            stream_pool.cached_len(),
            0,
            "revoked peer connection must never be cached in pool"
        );

        stream_pool.shutdown_all();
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

        let stream_pool = PenStreamPool::new(
            gid,
            "lab".to_owned(),
            local_sk.public_key(),
            Arc::clone(&endpoint),
            Arc::clone(&routes),
            routes_version,
            pen_cancel.clone(),
            true,
        );

        let shared = Arc::new(ConnectSharedState {
            spec: ValidatedConnectSpec {
                name: "ollama".to_owned(),
                service: "ollama".to_owned(),
                peer_id: Some(remote_pk),
                peer_id_hex: Some(remote_pk.to_hex()),
                bind: ConnectBindTarget::Tcp("127.0.0.1:19435".parse().unwrap()),
                browser_exit: false,
            },
            pen_slug: "lab".to_owned(),
            group_id: gid,
            own_device_pubkey: local_sk.public_key(),
            routes: Arc::clone(&routes),
            stream_pool: Arc::clone(&stream_pool),
            inner,
            event_bus: DaemonEventBus::new(),
            allow_insecure_http: true,
            timings,
            entries: Arc::clone(&entries),
            browser_exits: Arc::new(DashMap::new()),
            local_tcp_bound: AtomicBool::new(false),
            streams_cancel: std::sync::Mutex::new(CancellationToken::new()),
            last_policy: std::sync::Mutex::new(None),
            damper: std::sync::Mutex::new(ConnectEventDamper::new(Duration::from_millis(10))),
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

        stream_pool.shutdown_all();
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
            proto: StreamProto::Udp,
            default_port: Some(2456),
            http_identity: false,
            direct_only: true,
            local_owned: false,
        });
        let routes = Arc::new(RwLock::new(table));
        let (routes_version, _rx) = watch::channel(0u64);
        let pen_cancel = CancellationToken::new();
        let stream_pool = PenStreamPool::new(
            gid,
            "lab".to_owned(),
            local_sk.public_key(),
            Arc::clone(&endpoint),
            Arc::clone(&routes),
            routes_version,
            pen_cancel,
            true,
        );

        // 1. UDP listener paired with Unix socket bind -> fail closed `udp_unix_unsupported`.
        let shared_unix = ConnectSharedState {
            spec: ValidatedConnectSpec {
                name: "valh".to_owned(),
                service: "valh".to_owned(),
                peer_id: None,
                peer_id_hex: None,
                bind: ConnectBindTarget::Unix(PathBuf::from("/tmp/valh.sock")),
                browser_exit: false,
            },
            pen_slug: "lab".to_owned(),
            group_id: gid,
            own_device_pubkey: local_sk.public_key(),
            routes: Arc::clone(&routes),
            stream_pool: Arc::clone(&stream_pool),
            inner: Arc::clone(&inner),
            event_bus: DaemonEventBus::new(),
            allow_insecure_http: true,
            timings: ConnectSupervisorTimings::default(),
            entries: Arc::new(DashMap::new()),
            browser_exits: Arc::new(DashMap::new()),
            local_tcp_bound: AtomicBool::new(false),
            streams_cancel: std::sync::Mutex::new(CancellationToken::new()),
            last_policy: std::sync::Mutex::new(None),
            damper: std::sync::Mutex::new(ConnectEventDamper::default()),
            state_notify: tokio::sync::Notify::new(),
        };
        assert!(matches!(
            shared_unix.evaluate_connect_resolution(),
            ConnectResolution::Denied {
                reason: "udp_unix_unsupported",
                ..
            }
        ));

        // 2. TCP bind resolves UDP service with `StreamProto::Udp`, `needs_tofu_pin = true`.
        let shared_tcp = ConnectSharedState {
            spec: ValidatedConnectSpec {
                name: "valh".to_owned(),
                service: "valh".to_owned(),
                peer_id: None,
                peer_id_hex: None,
                bind: ConnectBindTarget::Tcp("127.0.0.1:2456".parse().unwrap()),
                browser_exit: false,
            },
            pen_slug: "lab".to_owned(),
            group_id: gid,
            own_device_pubkey: local_sk.public_key(),
            routes: Arc::clone(&routes),
            stream_pool: Arc::clone(&stream_pool),
            inner,
            event_bus: DaemonEventBus::new(),
            allow_insecure_http: true,
            timings: ConnectSupervisorTimings::default(),
            entries: Arc::new(DashMap::new()),
            browser_exits: Arc::new(DashMap::new()),
            local_tcp_bound: AtomicBool::new(false),
            streams_cancel: std::sync::Mutex::new(CancellationToken::new()),
            last_policy: std::sync::Mutex::new(None),
            damper: std::sync::Mutex::new(ConnectEventDamper::default()),
            state_notify: tokio::sync::Notify::new(),
        };
        match shared_tcp.evaluate_connect_resolution() {
            ConnectResolution::Ready(p) => {
                assert_eq!(p.host_peer_id, host_a);
                assert_eq!(p.proto, StreamProto::Udp);
                assert!(p.needs_tofu_pin);
            }
            other => panic!("expected Ready(StreamProto::Udp), got {other:?}"),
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

        stream_pool.shutdown_all();
        endpoint.shutdown().await;
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn d131_browser_exit_connect_validation_resolution_and_live_status_fail_closed() {
        use hogman_net::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};

        let own_pk = sample_pk();
        let remote_pk = sample_pk();
        let dg = DialGuard::new();

        // 1. Valid browser_exit on 127.0.0.1:<1024..=65535> serializes cleanly and omits false.
        let valid_exit = LocalConnectSpec::tcp(
            "home-exit",
            "home-exit",
            Some(remote_pk.to_hex()),
            "127.0.0.1:1080".parse().unwrap(),
        )
        .with_browser_exit(true);
        let validated = valid_exit.validate(&own_pk, &dg).unwrap();
        assert!(validated.browser_exit);
        let json_true = serde_json::to_string(&valid_exit).unwrap();
        assert!(json_true.contains("\"browser_exit\":true"));
        let decoded: LocalConnectSpec = serde_json::from_str(&json_true).unwrap();
        assert_eq!(decoded, valid_exit);

        let plain_tcp = LocalConnectSpec::tcp(
            "plain-svc",
            "api",
            None,
            "127.0.0.1:19090".parse().unwrap(),
        );
        let json_false = serde_json::to_string(&plain_tcp).unwrap();
        assert!(!json_false.contains("browser_exit"));
        // Backwards compatibility: legacy connects.json without `browser_exit` defaults to false.
        let legacy_decoded: LocalConnectSpec = serde_json::from_str(&json_false).unwrap();
        assert!(!legacy_decoded.browser_exit);

        // 2. Reject IPv6 [::1], IPv4-mapped IPv6 [::ffff:127.0.0.1], ports < 1024, and Unix sockets!
        for bad_addr in [
            "[::1]:1080",
            "[::ffff:127.0.0.1]:1080",
            "127.0.0.1:0",
            "127.0.0.1:80",
            "127.0.0.1:1023",
            "127.0.0.2:1080",
            "192.0.2.1:1080",
        ] {
            let bad = LocalConnectSpec::tcp(
                "bad-exit",
                "home-exit",
                Some(remote_pk.to_hex()),
                bad_addr.parse().unwrap(),
            )
            .with_browser_exit(true);
            assert!(
                bad.validate(&own_pk, &dg).is_err(),
                "browser_exit on {bad_addr} must fail closed"
            );
        }
        let bad_unix = LocalConnectSpec::unix(
            "unix-exit",
            "home-exit",
            Some(remote_pk.to_hex()),
            "/tmp/exit.sock",
        )
        .with_browser_exit(true);
        assert!(bad_unix.validate(&own_pk, &dg).is_err());

        // 3. Runtime resolution & LiveBrowserExitStatus fail closed on UDP, http_identity,
        //    unbind, and peer revocation.
        hogman_net::ensure_crypto_provider();
        let gid = GroupId::generate().unwrap();
        let local_sk = Ed25519SecretKey::generate().unwrap();
        let host_pk = Ed25519SecretKey::generate().unwrap().public_key();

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
        let state_dir = std::env::temp_dir().join(format!("hm-conn-exit-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&state_dir).unwrap();
        let inner = DaemonInner::new_for_test(state_dir.clone());

        let mut table = LivePenRouteTable::default();
        table.active_members.insert(host_pk);
        table.active_hosts.insert(host_pk);
        table.resolved_connect_services.push(ResolvedConnectService {
            slug: "home-exit".to_owned(),
            host_peer_id: host_pk,
            host_handle: Some("alice".to_owned()),
            host_device_name: Some("home-mini".to_owned()),
            proto: StreamProto::Tcp,
            default_port: None,
            http_identity: false,
            direct_only: false,
            local_owned: false,
        });
        let routes = Arc::new(RwLock::new(table));
        let (routes_version, _rx) = watch::channel(0u64);
        let pen_cancel = CancellationToken::new();
        let stream_pool = PenStreamPool::new(
            gid,
            "home-pen".to_owned(),
            local_sk.public_key(),
            Arc::clone(&endpoint),
            Arc::clone(&routes),
            routes_version,
            pen_cancel,
            true,
        );

        let entries = Arc::new(DashMap::new());
        entries.insert(
            "home-exit".to_owned(),
            ConnectListEntry {
                pen_slug: "home-pen".to_owned(),
                group_id: gid.to_hex(),
                name: "home-exit".to_owned(),
                service: "home-exit".to_owned(),
                peer_id: host_pk.to_hex(),
                proto: "tcp".to_owned(),
                bind: "127.0.0.1:1080".to_owned(),
                state: "idle".to_owned(),
                last_error_reason: None,
                persistent: true,
                http_mode: false,
                direct_only: false,
            },
        );
        let browser_exits = Arc::new(DashMap::new());
        let shared = ConnectSharedState {
            spec: ValidatedConnectSpec {
                name: "home-exit".to_owned(),
                service: "home-exit".to_owned(),
                peer_id: Some(host_pk),
                peer_id_hex: Some(host_pk.to_hex()),
                bind: ConnectBindTarget::Tcp("127.0.0.1:1080".parse().unwrap()),
                browser_exit: true,
            },
            pen_slug: "home-pen".to_owned(),
            group_id: gid,
            own_device_pubkey: local_sk.public_key(),
            routes: Arc::clone(&routes),
            stream_pool: Arc::clone(&stream_pool),
            inner,
            event_bus: DaemonEventBus::new(),
            allow_insecure_http: true,
            timings: ConnectSupervisorTimings::default(),
            entries: Arc::clone(&entries),
            browser_exits: Arc::clone(&browser_exits),
            local_tcp_bound: AtomicBool::new(false),
            streams_cancel: std::sync::Mutex::new(CancellationToken::new()),
            last_policy: std::sync::Mutex::new(None),
            damper: std::sync::Mutex::new(ConnectEventDamper::default()),
            state_notify: tokio::sync::Notify::new(),
        };

        // Unbound -> up == false.
        shared.sync_browser_exit_status();
        assert!(!browser_exits.get("home-exit").unwrap().up);

        // Bound + valid raw TCP -> up == true with resolved_host_pubkey.
        shared.local_tcp_bound.store(true, Ordering::Release);
        shared.sync_browser_exit_status();
        let st = browser_exits.get("home-exit").unwrap().clone();
        assert!(st.up);
        assert_eq!(st.port, 1080);
        assert_eq!(st.resolved_host_pubkey, Some(host_pk));

        // Remote switches to http_identity -> Denied & up == false.
        routes.write().unwrap().resolved_connect_services[0].http_identity = true;
        assert!(matches!(
            shared.evaluate_connect_resolution(),
            ConnectResolution::Denied {
                reason: "browser_exit_http_identity_unsupported",
                ..
            }
        ));
        shared.sync_browser_exit_status();
        assert!(!browser_exits.get("home-exit").unwrap().up);

        // Remote switches to UDP -> Denied & up == false.
        {
            let mut tbl = routes.write().unwrap();
            tbl.resolved_connect_services[0].http_identity = false;
            tbl.resolved_connect_services[0].proto = StreamProto::Udp;
        }
        assert!(matches!(
            shared.evaluate_connect_resolution(),
            ConnectResolution::Denied {
                reason: "browser_exit_udp_unsupported",
                ..
            }
        ));
        shared.sync_browser_exit_status();
        assert!(!browser_exits.get("home-exit").unwrap().up);

        // Restore raw TCP -> recovers up == true, then peer revoked -> up == false.
        routes.write().unwrap().resolved_connect_services[0].proto = StreamProto::Tcp;
        shared.sync_browser_exit_status();
        assert!(browser_exits.get("home-exit").unwrap().up);

        routes.write().unwrap().active_members.remove(&host_pk);
        shared.sync_browser_exit_status();
        assert!(!browser_exits.get("home-exit").unwrap().up);

        stream_pool.shutdown_all();
        endpoint.shutdown().await;
        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
