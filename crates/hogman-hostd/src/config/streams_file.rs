//! Strictly local `0600` `O_NOFOLLOW` persistent listeners file
//! (`<state_dir>/pens/<gid_hex>/streams.json`, schema `version = 2`) for `hogman-hostd`.
//!
//! Stores TCP, UDP, and TCP+UDP (`ALPN_STREAM`) persistent listeners cleanly separated from
//! `shares.json` so listener-only hosts never touch ACME, WebPKI, or `ALPN_WEB` routing,
//! while validating every `service` slug with strict `validate_share_slug` (`3..=20` chars,
//! no `--`, not reserved).

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use hogman_dag::names::validate_share_slug;
use hogman_dag::{Ed25519PublicKey, GroupId, StreamProto};
use hogman_net::target_validation::is_denied_game_port;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tracing::warn;

use super::shares_file::{
    preserve_v1_backup_before_v2_overwrite, read_strict_owner_file,
    read_strict_owner_file_optional, write_strict_owner_file,
};
use crate::acl::AllowedPeers;
use crate::ssrf::{DialGuard, unmap_ip};
use crate::stream_host::{
    DEFAULT_STREAM_MAX_BODY_BYTES, DEFAULT_STREAM_MAX_CONCURRENT, DEFAULT_STREAM_MAX_PER_PEER,
    DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS, StreamServiceSpec, StreamTarget,
    validate_stream_service_spec,
};
use crate::{HostdError, Result};

/// Current schema version for [`LocalStreamsFile`] (`v0.2.15` slimmed unified listeners format).
pub const LOCAL_STREAMS_FILE_VERSION: u32 = 2;

/// Maximum persistent listeners allowed per pen (`RT-3`).
pub const MAX_PERSISTENT_STREAMS_PER_PEN: usize = 16;

/// Maximum allowed size of a local `streams.json` file (`256 KiB`).
pub const MAX_LOCAL_STREAMS_FILE_BYTES: u64 = 256 * 1024;

/// Maximum allowed remote peers per persistent listener (`128`).
pub const MAX_STREAM_ALLOWED_PEERS: usize = 128;

const fn default_true() -> bool {
    true
}

/// Returns the default per-pen `0600` `streams.json` path (`<state_dir>/pens/<gid_hex>/streams.json`).
pub fn default_streams_file_path(state_dir: &Path, group_id: &GroupId) -> PathBuf {
    state_dir
        .join("pens")
        .join(group_id.to_hex())
        .join("streams.json")
}

/// Persisted allowlist representation in `streams.json` (`v2`): either `"all"` (every active
/// Layer-0 pen member) or an explicit array of `1..=128` 64-hex Ed25519 device public keys.
///
/// Rejects `"*"`, `"pen"`, any other string, and empty arrays fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalAllowedPeers {
    All,
    Explicit(Vec<String>),
}

impl LocalAllowedPeers {
    /// Authorizes every active, non-revoked Layer-0 pen member (`"all"`).
    pub const fn all() -> Self {
        Self::All
    }

    /// Authorizes an explicit sorted, deduplicated list of lowercase 64-hex Ed25519 pubkeys.
    pub fn explicit(peers: Vec<String>) -> Self {
        Self::Explicit(normalize_allowed_peers_strings(peers))
    }

    /// Returns `true` iff this allowlist is `"all"`.
    pub const fn is_all(&self) -> bool {
        matches!(self, Self::All)
    }

    /// Returns the explicit 64-hex peer list, or `None` when [`Self::All`].
    pub fn explicit_peers(&self) -> Option<&[String]> {
        match self {
            Self::All => None,
            Self::Explicit(v) => Some(v.as_slice()),
        }
    }

    /// Normalizes explicit peer strings (lowercase, sorted, deduplicated).
    pub fn normalized(self) -> Self {
        match self {
            Self::All => Self::All,
            Self::Explicit(v) => Self::Explicit(normalize_allowed_peers_strings(v)),
        }
    }

    /// Validates and parses this persisted allowlist into a runtime [`AllowedPeers`].
    pub fn to_allowed_peers(&self, service: &str) -> Result<AllowedPeers> {
        match self {
            Self::All => Ok(AllowedPeers::AllPenMembers),
            Self::Explicit(raw_peers) => {
                if raw_peers.is_empty() {
                    return Err(HostdError::Config(format!(
                        "persistent listener {service:?} requires at least one allowed peer (default-deny)"
                    )));
                }
                if raw_peers.len() > MAX_STREAM_ALLOWED_PEERS {
                    return Err(HostdError::Config(format!(
                        "persistent listener {service:?} allowed_peers count {} exceeds maximum ({MAX_STREAM_ALLOWED_PEERS})",
                        raw_peers.len()
                    )));
                }
                let mut set = HashSet::with_capacity(raw_peers.len());
                for raw_peer in raw_peers {
                    let trimmed = raw_peer.trim();
                    if trimmed == "*" || trimmed.eq_ignore_ascii_case("pen") || trimmed.eq_ignore_ascii_case("all") {
                        return Err(HostdError::Config(format!(
                            "persistent listener {service:?} invalid allowed_peers list entry {raw_peer:?}; use \"all\" (not inside a list) or explicit 64-hex Ed25519 pubkeys"
                        )));
                    }
                    if raw_peer.len() != 64 || !raw_peer.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(HostdError::Config(format!(
                            "persistent listener {service:?} allowed_peers entry {raw_peer:?} must be an exact 64-hex Ed25519 public key"
                        )));
                    }
                    let pk = Ed25519PublicKey::from_hex(&raw_peer.to_ascii_lowercase()).map_err(
                        |err| {
                            HostdError::Config(format!(
                                "persistent listener {service:?} invalid allowed_peers entry {raw_peer:?}: {err}"
                            ))
                        },
                    )?;
                    pk.validate().map_err(|err| {
                        HostdError::Config(format!(
                            "persistent listener {service:?} invalid Ed25519 public key {raw_peer:?}: {err}"
                        ))
                    })?;
                    set.insert(pk);
                }
                Ok(AllowedPeers::Explicit(set))
            }
        }
    }
}

impl Serialize for LocalAllowedPeers {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::All => serializer.serialize_str("all"),
            Self::Explicit(peers) => peers.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for LocalAllowedPeers {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct AllowedPeersVisitor;

        impl<'de> Visitor<'de> for AllowedPeersVisitor {
            type Value = LocalAllowedPeers;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("\"all\" or an array of 64-hex Ed25519 public keys")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                if v == "all" {
                    Ok(LocalAllowedPeers::All)
                } else {
                    Err(E::custom(format!(
                        "invalid allowed_peers value {v:?}: use \"all\" for all pen members or an array of 64-hex Ed25519 public keys"
                    )))
                }
            }

            fn visit_seq<A: de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(item) = seq.next_element::<String>()? {
                    out.push(item);
                }
                Ok(LocalAllowedPeers::Explicit(out))
            }
        }

        deserializer.deserialize_any(AllowedPeersVisitor)
    }
}

/// Per-pen local `streams.json` schema (`version = 2`, `0600 | O_NOFOLLOW`, `<= 256 KiB`,
/// `deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalStreamsFile {
    /// Schema version (must equal [`LOCAL_STREAMS_FILE_VERSION`] = `2`).
    pub version: u32,
    /// Persistent `ALPN_STREAM` listener specifications (TCP, UDP, and TCP+UDP).
    #[serde(default)]
    pub streams: Vec<LocalStreamSpec>,
}

impl Default for LocalStreamsFile {
    fn default() -> Self {
        Self::empty()
    }
}

/// A single persistent listener entry in [`LocalStreamsFile`] (`v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalStreamSpec {
    /// Strict share slug (`3..=20` chars, `[a-z0-9-]`, no `--`, not reserved).
    pub service: String,
    /// Loopback TCP/UDP target (`127.0.0.1:<port>` or `[::1]:<port>`). Exactly one of
    /// `target_addr` or `target_unix` must be `Some`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_addr: Option<SocketAddr>,
    /// Absolute owner-only Unix socket path (`<= 103` bytes, never `unix://`; TCP only).
    /// Exactly one of `target_addr` or `target_unix` must be `Some`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_unix: Option<String>,
    /// Transport protocol (`"tcp"` default, `"udp"`, or `"tcp_udp"` — all over `ALPN_STREAM`).
    #[serde(default)]
    pub proto: StreamProto,
    /// Peer allowlist: `"all"` or explicit 64-hex Ed25519 peer public keys (`1..=128`).
    pub allowed_peers: LocalAllowedPeers,
    /// Direct peer-to-peer path requirement (`true` by default; `false` allows relay fallback on
    /// TCP only and is forbidden on `udp` / `tcp_udp`).
    #[serde(default = "default_true")]
    pub direct_only: bool,
    /// Bridge strictly one HTTP/1.1 request per QUIC bi-stream with verified GMK-free
    /// `X-Hogman-*` identity headers (default `false`; TCP-only and forbidden with `"all"`).
    #[serde(default)]
    pub http_identity: bool,
    /// Optional raw absolute path to a 32-byte `0600` HMAC-SHA256 key file for prepending a
    /// signed `HGPI\x01` peer-identity preamble on every accepted Unix-socket stream before
    /// splicing (`D-130` / `T-47`; TCP Unix-socket listeners only; forbidden alongside
    /// `http_identity = true` or loopback TCP/UDP targets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_identity_key: Option<String>,
}

impl LocalStreamSpec {
    /// Constructs a persistent TCP (`ALPN_STREAM`) listener targeting a loopback address.
    pub fn tcp(
        service: impl Into<String>,
        target_addr: SocketAddr,
        allowed_peers: LocalAllowedPeers,
    ) -> Self {
        Self {
            service: service.into(),
            target_addr: Some(target_addr),
            target_unix: None,
            proto: StreamProto::Tcp,
            allowed_peers: allowed_peers.normalized(),
            direct_only: true,
            http_identity: false,
            peer_identity_key: None,
        }
    }

    /// Constructs a persistent TCP (`ALPN_STREAM`) listener targeting an owner-only Unix socket.
    pub fn unix(
        service: impl Into<String>,
        target_unix: impl Into<String>,
        allowed_peers: LocalAllowedPeers,
    ) -> Self {
        Self {
            service: service.into(),
            target_addr: None,
            target_unix: Some(target_unix.into()),
            proto: StreamProto::Tcp,
            allowed_peers: allowed_peers.normalized(),
            direct_only: true,
            http_identity: false,
            peer_identity_key: None,
        }
    }

    /// Constructs a persistent Direct-Only UDP (`ALPN_STREAM`) listener targeting loopback UDP.
    pub fn udp(
        service: impl Into<String>,
        target_addr: SocketAddr,
        allowed_peers: LocalAllowedPeers,
    ) -> Self {
        Self {
            service: service.into(),
            target_addr: Some(target_addr),
            target_unix: None,
            proto: StreamProto::Udp,
            allowed_peers: allowed_peers.normalized(),
            direct_only: true,
            http_identity: false,
            peer_identity_key: None,
        }
    }

    /// Constructs a persistent Direct-Only TCP+UDP (`ALPN_STREAM`) listener targeting loopback.
    pub fn tcp_udp(
        service: impl Into<String>,
        target_addr: SocketAddr,
        allowed_peers: LocalAllowedPeers,
    ) -> Self {
        Self {
            service: service.into(),
            target_addr: Some(target_addr),
            target_unix: None,
            proto: StreamProto::TcpUdp,
            allowed_peers: allowed_peers.normalized(),
            direct_only: true,
            http_identity: false,
            peer_identity_key: None,
        }
    }

    /// Sets `proto` on this spec.
    pub const fn with_proto(mut self, proto: StreamProto) -> Self {
        self.proto = proto;
        self
    }

    /// Sets `direct_only` on this spec.
    pub const fn with_direct_only(mut self, direct_only: bool) -> Self {
        self.direct_only = direct_only;
        self
    }

    /// Sets `http_identity` on this spec.
    pub const fn with_http_identity(mut self, http_identity: bool) -> Self {
        self.http_identity = http_identity;
        self
    }

    /// Sets `peer_identity_key` on this spec.
    pub fn with_peer_identity_key(mut self, path: impl Into<String>) -> Self {
        self.peer_identity_key = Some(path.into());
        self
    }

    /// Validates this persistent listener spec (TCP, UDP, or TCP+UDP) and converts it into a
    /// runtime [`StreamServiceSpec`].
    pub fn to_stream_service_spec(&self, dial_guard: &DialGuard) -> Result<StreamServiceSpec> {
        validate_share_slug(&self.service).map_err(|err| {
            HostdError::Config(format!(
                "invalid persistent listener slug {:?}: {err}",
                self.service
            ))
        })?;

        let target = match (&self.target_addr, &self.target_unix) {
            (Some(addr), None) => {
                let canonical_ip = unmap_ip(addr.ip());
                if !canonical_ip.is_loopback() {
                    return Err(HostdError::Ssrf(format!(
                        "persistent listener {:?} target_addr {addr} must be a loopback address",
                        self.service
                    )));
                }
                StreamTarget::LoopbackAddr(SocketAddr::new(canonical_ip, addr.port()))
            }
            (None, Some(raw_unix)) => {
                if self.proto.allows_udp() {
                    return Err(HostdError::Config(format!(
                        "listener {:?}: proto {} does not support Unix socket targets (TCP-only)",
                        self.service,
                        self.proto.as_str()
                    )));
                }
                if raw_unix.starts_with("unix://") {
                    return Err(HostdError::Config(format!(
                        "persistent listener {:?} target_unix must be a raw absolute filesystem path, not a unix:// URL",
                        self.service
                    )));
                }
                StreamTarget::UnixSocket(PathBuf::from(raw_unix))
            }
            (Some(_), Some(_)) => {
                return Err(HostdError::Config(format!(
                    "persistent listener {:?} must set exactly one of target_addr or target_unix, not both",
                    self.service
                )));
            }
            (None, None) => {
                return Err(HostdError::Config(format!(
                    "persistent listener {:?} must set either target_addr or target_unix",
                    self.service
                )));
            }
        };

        if self.proto.allows_udp() {
            if !self.direct_only {
                return Err(HostdError::Config(format!(
                    "listener {:?}: proto {} is strictly direct-only (direct_only = false is forbidden)",
                    self.service,
                    self.proto.as_str()
                )));
            }
            if self.http_identity {
                return Err(HostdError::Config(format!(
                    "listener {:?}: proto {} cannot enable http_identity (TCP-only)",
                    self.service,
                    self.proto.as_str()
                )));
            }
        }

        let allowed_peers = self.allowed_peers.to_allowed_peers(&self.service)?;
        let mut spec = StreamServiceSpec::new(self.service.clone(), target, allowed_peers)
            .with_proto(self.proto);
        spec.direct_only = self.direct_only;
        spec.http_identity = self.http_identity;
        if let Some(ref raw_key) = self.peer_identity_key {
            if raw_key.starts_with("unix://") {
                return Err(HostdError::Config(format!(
                    "persistent listener {:?} peer_identity_key must be a raw absolute filesystem path, not a unix:// URL",
                    self.service
                )));
            }
            spec.peer_identity_key = Some(PathBuf::from(raw_key));
        }

        let (validated_service, canonical_target) =
            validate_stream_service_spec(&spec, dial_guard)?;
        spec.service = validated_service;
        spec.target = canonical_target;
        Ok(spec)
    }
}

fn normalize_allowed_peers_strings(peers: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = peers
        .into_iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    out.sort();
    out.dedup();
    out
}

impl LocalStreamsFile {
    /// Creates a new v2 [`LocalStreamsFile`].
    pub fn new(streams: Vec<LocalStreamSpec>) -> Self {
        Self {
            version: LOCAL_STREAMS_FILE_VERSION,
            streams,
        }
    }

    /// Creates an empty v2 [`LocalStreamsFile`].
    pub fn empty() -> Self {
        Self::new(Vec::new())
    }

    /// Inserts or replaces a persistent listener entry keyed by `service`, normalizing and
    /// deduplicating explicit `allowed_peers` in deterministic sorted order.
    pub fn upsert_stream(&mut self, mut spec: LocalStreamSpec) {
        spec.allowed_peers = spec.allowed_peers.normalized();
        if let Some(existing) = self.streams.iter_mut().find(|s| s.service == spec.service) {
            *existing = spec;
        } else {
            self.streams.push(spec);
        }
        self.streams.sort_by(|a, b| a.service.cmp(&b.service));
    }

    /// Removes a persistent listener entry matched by `service`, returning `true` if removed.
    pub fn remove_stream(&mut self, service: &str) -> bool {
        let before = self.streams.len();
        self.streams.retain(|s| s.service != service);
        self.streams.len() != before
    }

    /// Loads and parses a [`LocalStreamsFile`] from disk with strict `0600`/`0400` +
    /// `O_NOFOLLOW` + owner-UID + `<= 256 KiB` checks (performing lossless in-memory upgrade
    /// from authentic `version == 1` files when no security tightening would be weakened).
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let raw = read_strict_owner_file(path, MAX_LOCAL_STREAMS_FILE_BYTES)?;
        parse_local_streams_json_with_source_version(path, &raw).map(|(file, _)| file)
    }

    /// Loads a [`LocalStreamsFile`] if it exists, returning `Ok(None)` ONLY when `path`
    /// genuinely does not exist (`ENOENT`). Symlinks, bad permissions, wrong owner, oversized
    /// files, un-migratable legacy v1 files, or malformed/unknown-field JSON all fail closed.
    pub fn load_from_file_optional(path: &Path) -> Result<Option<Self>> {
        Ok(Self::load_from_file_optional_with_source_version(path)?.map(|(file, _)| file))
    }

    /// Like [`Self::load_from_file_optional`], also returning the on-disk schema version
    /// (`1` when losslessly upgraded in memory, `2` when already current) so `hogman apply`
    /// can persist the upgraded `version: 2` file even when listener entries are unchanged.
    pub fn load_from_file_optional_with_source_version(
        path: &Path,
    ) -> Result<Option<(Self, u32)>> {
        let Some(raw) = read_strict_owner_file_optional(path, MAX_LOCAL_STREAMS_FILE_BYTES)? else {
            return Ok(None);
        };
        Ok(Some(parse_local_streams_json_with_source_version(
            path, &raw,
        )?))
    }

    /// Atomically writes this [`LocalStreamsFile`] to `path` with strict `0600` permissions,
    /// `O_NOFOLLOW`, zero symlink traversal, and `<= 256 KiB` size enforcement.
    ///
    /// When replacing an existing on-disk `version: 1` file, preserves the original v1 bytes
    /// at `<path>.v1.bak` (`0600`, `O_NOFOLLOW`, rejecting symlink targets) first if no
    /// backup already exists (`I-181`).
    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        if self.version != LOCAL_STREAMS_FILE_VERSION {
            return Err(HostdError::Config(format!(
                "refusing to write LocalStreamsFile with unsupported version {} (expected {LOCAL_STREAMS_FILE_VERSION})",
                self.version
            )));
        }
        if self.streams.len() > MAX_PERSISTENT_STREAMS_PER_PEN {
            return Err(HostdError::Config(format!(
                "refusing to write LocalStreamsFile with {} listeners (maximum {MAX_PERSISTENT_STREAMS_PER_PEN} per pen)",
                self.streams.len()
            )));
        }
        let bytes = serde_json::to_vec_pretty(self).map_err(|err| {
            HostdError::Config(format!("failed to serialize local streams file: {err}"))
        })?;
        let _ = preserve_v1_backup_before_v2_overwrite(path, MAX_LOCAL_STREAMS_FILE_BYTES)?;
        write_strict_owner_file(path, &bytes, MAX_LOCAL_STREAMS_FILE_BYTES)
    }

    /// Validates every listener entry in this file (TCP, UDP, and TCP+UDP) and converts them
    /// into runtime [`StreamServiceSpec`]s.
    ///
    /// Enforces `version == 2`, `MAX_PERSISTENT_STREAMS_PER_PEN`, unique `service` slugs,
    /// strict `validate_share_slug`, `allow = "all"` sensitive-port / `http_identity` bans,
    /// UDP direct-only / no-`http_identity` / no-Unix-socket bans, and [`DialGuard`].
    pub fn to_stream_service_specs(&self, dial_guard: &DialGuard) -> Result<Vec<StreamServiceSpec>> {
        if self.version != LOCAL_STREAMS_FILE_VERSION {
            return Err(HostdError::Config(format!(
                "unsupported LocalStreamsFile version {} (expected {LOCAL_STREAMS_FILE_VERSION})",
                self.version
            )));
        }
        if self.streams.len() > MAX_PERSISTENT_STREAMS_PER_PEN {
            return Err(HostdError::Config(format!(
                "persistent listener count {} exceeds maximum ({MAX_PERSISTENT_STREAMS_PER_PEN}) per pen",
                self.streams.len()
            )));
        }

        let mut out = Vec::with_capacity(self.streams.len());
        let mut seen_services = HashSet::with_capacity(self.streams.len());
        for spec in &self.streams {
            let runtime = spec.to_stream_service_spec(dial_guard)?;
            if !seen_services.insert(runtime.service.clone()) {
                return Err(HostdError::Config(format!(
                    "duplicate persistent listener service {:?} in streams.json",
                    runtime.service
                )));
            }
            out.push(runtime);
        }
        Ok(out)
    }
}

const fn default_v1_max_concurrent_streams() -> usize {
    DEFAULT_STREAM_MAX_CONCURRENT
}

const fn default_v1_max_streams_per_peer() -> usize {
    DEFAULT_STREAM_MAX_PER_PEER
}

const fn default_v1_max_body_bytes() -> u64 {
    DEFAULT_STREAM_MAX_BODY_BYTES
}

const fn default_v1_upstream_response_header_timeout_secs() -> u64 {
    DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS
}

/// Private v0.2.14 `streams.json` (`version = 1`) schema for strict lossless read-only upgrade.
/// Never serialized — [`LocalStreamsFile::save_to_file`] always writes `version = 2`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalStreamsFileV1 {
    version: u32,
    #[serde(default)]
    streams: Vec<LocalStreamSpecV1>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalStreamSpecV1 {
    service: String,
    #[serde(default)]
    target_tcp: Option<SocketAddr>,
    #[serde(default)]
    target_unix: Option<String>,
    allowed_peers: Vec<String>,
    #[serde(default)]
    http_identity: bool,
    #[serde(default)]
    allow_loopback_identity_headers: bool,
    #[serde(default)]
    allow_relay: bool,
    #[serde(default)]
    allow_sensitive_port: bool,
    #[serde(default = "default_v1_max_concurrent_streams")]
    max_concurrent_streams: usize,
    #[serde(default = "default_v1_max_streams_per_peer")]
    max_streams_per_peer: usize,
    #[serde(default = "default_v1_max_body_bytes")]
    max_body_bytes: u64,
    #[serde(default = "default_v1_upstream_response_header_timeout_secs")]
    upstream_response_header_timeout_secs: u64,
    #[serde(default)]
    #[allow(dead_code)]
    log_requests: bool,
}

fn upgrade_v1_streams_file(path: &Path, v1: LocalStreamsFileV1) -> Result<LocalStreamsFile> {
    if v1.version != 1 {
        return Err(HostdError::Config(format!(
            "unsupported local streams file {} version {} (expected {LOCAL_STREAMS_FILE_VERSION})",
            path.display(),
            v1.version
        )));
    }

    let mut upgraded_streams = Vec::with_capacity(v1.streams.len());
    for spec in v1.streams {
        if spec.allow_loopback_identity_headers && !spec.http_identity {
            return Err(HostdError::Config(format!(
                "local streams file {} listener {:?}: allow_loopback_identity_headers requires http_identity = true",
                path.display(),
                spec.service
            )));
        }
        if spec.max_concurrent_streams == 0
            || spec.max_streams_per_peer == 0
            || spec.max_body_bytes == 0
            || spec.upstream_response_header_timeout_secs == 0
        {
            return Err(HostdError::Config(format!(
                "local streams file {} listener {:?}: invalid zero stream limit",
                path.display(),
                spec.service
            )));
        }
        if spec.http_identity && spec.target_tcp.is_some() && !spec.allow_loopback_identity_headers
        {
            return Err(HostdError::LegacySchemaVersion(format!(
                "legacy local streams file {} (version 1) listener {:?} sets 'http_identity = true' on target_tcp without v1 'allow_loopback_identity_headers = true'; update hogman.toml and re-run 'hogman apply' to replace with v{LOCAL_STREAMS_FILE_VERSION}",
                path.display(),
                spec.service
            )));
        }
        if let Some(addr) = spec.target_tcp
            && is_denied_game_port(addr.port())
            && !spec.allow_sensitive_port
        {
            return Err(HostdError::LegacySchemaVersion(format!(
                "legacy local streams file {} (version 1) listener {:?} targets sensitive port {} without v1 'allow_sensitive_port = true'; update hogman.toml and re-run 'hogman apply' to replace with v{LOCAL_STREAMS_FILE_VERSION}",
                path.display(),
                spec.service,
                addr.port()
            )));
        }
        if spec.max_concurrent_streams < DEFAULT_STREAM_MAX_CONCURRENT {
            return Err(HostdError::LegacySchemaVersion(format!(
                "legacy local streams file {} (version 1) listener {:?} tightens max_concurrent_streams={} below v{LOCAL_STREAMS_FILE_VERSION} fixed default {DEFAULT_STREAM_MAX_CONCURRENT}; update hogman.toml and re-run 'hogman apply' to replace with v{LOCAL_STREAMS_FILE_VERSION}",
                path.display(),
                spec.service,
                spec.max_concurrent_streams
            )));
        }
        if spec.max_streams_per_peer < DEFAULT_STREAM_MAX_PER_PEER {
            return Err(HostdError::LegacySchemaVersion(format!(
                "legacy local streams file {} (version 1) listener {:?} tightens max_streams_per_peer={} below v{LOCAL_STREAMS_FILE_VERSION} fixed default {DEFAULT_STREAM_MAX_PER_PEER}; update hogman.toml and re-run 'hogman apply' to replace with v{LOCAL_STREAMS_FILE_VERSION}",
                path.display(),
                spec.service,
                spec.max_streams_per_peer
            )));
        }
        if spec.max_body_bytes < DEFAULT_STREAM_MAX_BODY_BYTES {
            return Err(HostdError::LegacySchemaVersion(format!(
                "legacy local streams file {} (version 1) listener {:?} tightens max_body_bytes={} below v{LOCAL_STREAMS_FILE_VERSION} fixed default {DEFAULT_STREAM_MAX_BODY_BYTES}; update hogman.toml and re-run 'hogman apply' to replace with v{LOCAL_STREAMS_FILE_VERSION}",
                path.display(),
                spec.service,
                spec.max_body_bytes
            )));
        }
        if spec.upstream_response_header_timeout_secs
            < DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS
        {
            return Err(HostdError::LegacySchemaVersion(format!(
                "legacy local streams file {} (version 1) listener {:?} tightens upstream_response_header_timeout_secs={} below v{LOCAL_STREAMS_FILE_VERSION} fixed default {DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS}; update hogman.toml and re-run 'hogman apply' to replace with v{LOCAL_STREAMS_FILE_VERSION}",
                path.display(),
                spec.service,
                spec.upstream_response_header_timeout_secs
            )));
        }

        upgraded_streams.push(LocalStreamSpec {
            service: spec.service,
            target_addr: spec.target_tcp,
            target_unix: spec.target_unix,
            proto: StreamProto::Tcp,
            allowed_peers: LocalAllowedPeers::Explicit(spec.allowed_peers).normalized(),
            direct_only: !spec.allow_relay,
            http_identity: spec.http_identity,
            peer_identity_key: None,
        });
    }

    warn!(
        path = %path.display(),
        streams = upgraded_streams.len(),
        "loaded legacy v1 streams.json and upgraded in memory to v{LOCAL_STREAMS_FILE_VERSION}; run 'hogman apply' or 'hogman listen' to persist v{LOCAL_STREAMS_FILE_VERSION}"
    );
    Ok(LocalStreamsFile {
        version: LOCAL_STREAMS_FILE_VERSION,
        streams: upgraded_streams,
    })
}

fn parse_local_streams_json_with_source_version(
    path: &Path,
    raw: &str,
) -> Result<(LocalStreamsFile, u32)> {
    // Inspect schema version before typed deserialization so authentic v1 files can be
    // losslessly upgraded in memory or rejected with typed `HostdError::LegacySchemaVersion`,
    // while corrupt JSON and unknown/future versions fail closed with `HostdError::Config`.
    let raw_val: serde_json::Value = serde_json::from_str(raw).map_err(|err| {
        HostdError::Config(format!(
            "failed to parse local streams file {}: {err}",
            path.display()
        ))
    })?;
    if let Some(ver) = raw_val.get("version").and_then(|v| v.as_u64())
        && ver != u64::from(LOCAL_STREAMS_FILE_VERSION)
    {
        if ver == 1 {
            let v1: LocalStreamsFileV1 = serde_json::from_value(raw_val).map_err(|err| {
                HostdError::Config(format!(
                    "failed to parse legacy v1 local streams file {}: {err}",
                    path.display()
                ))
            })?;
            return Ok((upgrade_v1_streams_file(path, v1)?, 1));
        }
        return Err(HostdError::Config(format!(
            "unsupported local streams file {} version {ver} (expected {LOCAL_STREAMS_FILE_VERSION})",
            path.display()
        )));
    }
    let parsed: LocalStreamsFile = serde_json::from_value(raw_val).map_err(|err| {
        HostdError::Config(format!(
            "failed to parse local streams file {}: {err}",
            path.display()
        ))
    })?;
    if parsed.version != LOCAL_STREAMS_FILE_VERSION {
        return Err(HostdError::Config(format!(
            "unsupported local streams file {} version {} (expected {LOCAL_STREAMS_FILE_VERSION})",
            path.display(),
            parsed.version
        )));
    }
    Ok((parsed, LOCAL_STREAMS_FILE_VERSION))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hogman_dag::Ed25519SecretKey;

    fn sample_peer_hex() -> String {
        Ed25519SecretKey::generate().unwrap().public_key().to_hex()
    }

    #[test]
    fn streams_file_roundtrip_and_strict_0600_io() {
        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let dir = std::env::temp_dir().join(format!("hm-streams-io-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = dir.join("streams.json");

        assert!(
            LocalStreamsFile::load_from_file_optional(&path)
                .unwrap()
                .is_none()
        );

        let peer_a = sample_peer_hex();
        let peer_b = sample_peer_hex();
        let mut file = LocalStreamsFile::empty();
        file.upsert_stream(LocalStreamSpec::tcp(
            "api-svc",
            "127.0.0.1:18080".parse().unwrap(),
            LocalAllowedPeers::explicit(vec![peer_b.to_uppercase(), peer_a.clone(), peer_a.clone()]),
        ));
        file.upsert_stream(LocalStreamSpec::udp(
            "valheim",
            "127.0.0.1:2456".parse().unwrap(),
            LocalAllowedPeers::All,
        ));
        file.save_to_file(&path).unwrap();

        let loaded = LocalStreamsFile::load_from_file_optional(&path)
            .unwrap()
            .expect("streams.json exists");
        assert_eq!(loaded.version, LOCAL_STREAMS_FILE_VERSION);
        assert_eq!(loaded.streams.len(), 2);
        assert_eq!(
            loaded.streams[0].allowed_peers.explicit_peers().unwrap().len(),
            2
        );
        assert!(loaded.streams[1].allowed_peers.is_all());

        let dg = DialGuard::new();
        let specs = loaded.to_stream_service_specs(&dg).unwrap();
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[0].service, "api-svc");
        assert_eq!(specs[0].proto, StreamProto::Tcp);
        assert_eq!(specs[1].service, "valheim");
        assert_eq!(specs[1].proto, StreamProto::Udp);
        assert!(specs[1].allowed_peers.is_all());

        // Compatible legacy version 1 file upgrades losslessly in memory to v2!
        let v1_path = dir.join("streams-v1.json");
        let v1_json = format!(
            r#"{{"version":1,"streams":[{{"service":"api","target_tcp":"127.0.0.1:18080","allowed_peers":["{peer_a}"],"allow_relay":true}}]}}"#
        );
        write_strict_owner_file(&v1_path, v1_json.as_bytes(), MAX_LOCAL_STREAMS_FILE_BYTES)
            .unwrap();
        let (v1_loaded, v1_src_ver) =
            LocalStreamsFile::load_from_file_optional_with_source_version(&v1_path)
                .unwrap()
                .expect("v1 streams.json exists");
        assert_eq!(v1_src_ver, 1);
        assert_eq!(v1_loaded.version, LOCAL_STREAMS_FILE_VERSION);
        assert_eq!(v1_loaded.streams.len(), 1);
        assert_eq!(v1_loaded.streams[0].service, "api");
        assert_eq!(
            v1_loaded.streams[0].target_addr,
            Some("127.0.0.1:18080".parse().unwrap())
        );
        assert_eq!(v1_loaded.streams[0].proto, StreamProto::Tcp);
        assert!(!v1_loaded.streams[0].direct_only);

        // Tightened legacy version 1 file fails closed with typed LegacySchemaVersion!
        let v1_tight_path = dir.join("streams-v1-tight.json");
        let v1_tight_json = format!(
            r#"{{"version":1,"streams":[{{"service":"api","target_tcp":"127.0.0.1:18080","allowed_peers":["{peer_a}"],"max_concurrent_streams":4}}]}}"#
        );
        write_strict_owner_file(
            &v1_tight_path,
            v1_tight_json.as_bytes(),
            MAX_LOCAL_STREAMS_FILE_BYTES,
        )
        .unwrap();
        let v1_err = LocalStreamsFile::load_from_file(&v1_tight_path).unwrap_err();
        assert!(
            matches!(v1_err, HostdError::LegacySchemaVersion(_)),
            "expected HostdError::LegacySchemaVersion, got: {v1_err:?}"
        );
        assert!(
            v1_err.to_string().contains("version 1")
                && v1_err.to_string().contains("hogman apply")
                && !v1_err.to_string().contains("hogman listen"),
            "expected actionable v1 migration error, got: {v1_err}"
        );

        // Reject loose permissions (0644) and symlinks fail-closed.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(LocalStreamsFile::load_from_file_optional(&path).is_err());
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

            let link = dir.join("streams-link.json");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(LocalStreamsFile::load_from_file_optional(&link).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn streams_file_validation_enforces_schema_caps_slugs_and_dial_guard() {
        let peer = sample_peer_hex();
        let dg = DialGuard::new();

        // Unknown fields (including removed v1/legacy fields such as target_tcp and pen_slug)
        // rejected fail-closed (deny_unknown_fields).
        for unknown_json in [
            format!(
                r#"{{"version":2,"streams":[{{"service":"api","target_addr":"127.0.0.1:18080","allowed_peers":["{peer}"],"bogus":true}}]}}"#
            ),
            format!(
                r#"{{"version":2,"streams":[{{"service":"api","target_tcp":"127.0.0.1:18080","allowed_peers":["{peer}"]}}]}}"#
            ),
            format!(
                r#"{{"version":2,"pen_slug":"homepen","streams":[{{"service":"api","target_addr":"127.0.0.1:18080","allowed_peers":["{peer}"]}}]}}"#
            ),
            format!(
                r#"{{"version":2,"streams":[{{"service":"api","target_addr":"127.0.0.1:18080","allowed_peers":["{peer}"],"allow_relay":true}}]}}"#
            ),
            format!(
                r#"{{"version":2,"streams":[{{"service":"api","target_addr":"127.0.0.1:18080","allowed_peers":["{peer}"],"max_body_bytes":1024}}]}}"#
            ),
        ] {
            assert!(
                serde_json::from_str::<LocalStreamsFile>(&unknown_json).is_err(),
                "must reject unknown/removed field: {unknown_json}"
            );
        }

        // Legacy string values "*" or "pen" rejected fail-closed!
        for bad_allow_str in [r#""*""#, r#""pen""#, r#""ALL""#] {
            let raw = format!(
                r#"{{"version":2,"streams":[{{"service":"api","target_addr":"127.0.0.1:18080","allowed_peers":{bad_allow_str}}}]}}"#
            );
            assert!(
                serde_json::from_str::<LocalStreamsFile>(&raw).is_err(),
                "must reject allowed_peers={bad_allow_str}"
            );
        }

        // Reserved or `--` or >20-char share slugs rejected.
        for bad_slug in [
            "admin",
            "home",
            "ns1",
            "foo--bar",
            "a",
            "this-slug-is-way-too-long-21",
        ] {
            let f = LocalStreamsFile::new(vec![LocalStreamSpec::tcp(
                bad_slug,
                "127.0.0.1:18080".parse().unwrap(),
                LocalAllowedPeers::explicit(vec![peer.clone()]),
            )]);
            assert!(
                f.to_stream_service_specs(&dg).is_err(),
                "bad slug {bad_slug:?} must fail validation"
            );
        }

        // Wildcard `"*"` or empty allowed_peers rejected.
        for bad_peers in [vec![], vec!["*".to_owned()], vec!["not-hex".to_owned()]] {
            let f = LocalStreamsFile::new(vec![LocalStreamSpec::tcp(
                "api",
                "127.0.0.1:18080".parse().unwrap(),
                LocalAllowedPeers::Explicit(bad_peers),
            )]);
            assert!(f.to_stream_service_specs(&dg).is_err());
        }

        // Hard security invariants:
        // 1. allow = "all" forbidden on sensitive ports (<1024 and D-92 denylist) for BOTH TCP and UDP!
        for sensitive_port in [22u16, 80, 443, 5432, 6379, 2375] {
            let tcp_sens = LocalStreamSpec::tcp(
                "sens-tcp",
                SocketAddr::from(([127, 0, 0, 1], sensitive_port)),
                LocalAllowedPeers::All,
            );
            assert!(
                tcp_sens.to_stream_service_spec(&dg).is_err(),
                "allow=all on TCP sensitive port {sensitive_port} must fail closed"
            );
            let udp_sens = LocalStreamSpec::udp(
                "sens-udp",
                SocketAddr::from(([127, 0, 0, 1], sensitive_port)),
                LocalAllowedPeers::All,
            );
            assert!(
                udp_sens.to_stream_service_spec(&dg).is_err(),
                "allow=all on UDP sensitive port {sensitive_port} must fail closed"
            );
        }

        // 2. allow = "all" forbidden with http_identity = true!
        let all_http = LocalStreamSpec::tcp(
            "api",
            "127.0.0.1:18080".parse().unwrap(),
            LocalAllowedPeers::All,
        )
        .with_http_identity(true);
        assert!(all_http.to_stream_service_spec(&dg).is_err());

        // 3. Explicit peers + http_identity = true on loopback TCP is valid at hostd layer!
        let exp_http = LocalStreamSpec::tcp(
            "api",
            "127.0.0.1:18080".parse().unwrap(),
            LocalAllowedPeers::explicit(vec![peer.clone()]),
        )
        .with_http_identity(true);
        assert!(exp_http.to_stream_service_spec(&dg).is_ok());

        // 4. UDP/TCP+UDP forbids target_unix, direct_only = false, and http_identity = true!
        let udp_relay = LocalStreamSpec::udp(
            "game",
            "127.0.0.1:2456".parse().unwrap(),
            LocalAllowedPeers::All,
        )
        .with_direct_only(false);
        assert!(udp_relay.to_stream_service_spec(&dg).is_err());
        let udp_http = LocalStreamSpec::udp(
            "game",
            "127.0.0.1:2456".parse().unwrap(),
            LocalAllowedPeers::explicit(vec![peer.clone()]),
        )
        .with_http_identity(true);
        assert!(udp_http.to_stream_service_spec(&dg).is_err());
        let mut udp_unix = LocalStreamSpec::unix(
            "game",
            "/tmp/game.sock",
            LocalAllowedPeers::explicit(vec![peer.clone()]),
        );
        udp_unix.proto = StreamProto::Udp;
        assert!(udp_unix.to_stream_service_spec(&dg).is_err());

        // Exactly one of target_addr / target_unix required, and unix:// strings forbidden.
        let mut both = LocalStreamSpec::tcp(
            "api",
            "127.0.0.1:18080".parse().unwrap(),
            LocalAllowedPeers::explicit(vec![peer.clone()]),
        );
        both.target_unix = Some("/tmp/api.sock".to_owned());
        assert!(both.to_stream_service_spec(&dg).is_err());

        let mut neither = LocalStreamSpec::tcp(
            "api",
            "127.0.0.1:18080".parse().unwrap(),
            LocalAllowedPeers::explicit(vec![peer.clone()]),
        );
        neither.target_addr = None;
        assert!(neither.to_stream_service_spec(&dg).is_err());

        let unix_url = LocalStreamSpec::unix(
            "api",
            "unix:///tmp/api.sock",
            LocalAllowedPeers::explicit(vec![peer.clone()]),
        );
        assert!(unix_url.to_stream_service_spec(&dg).is_err());

        // Dynamic DialGuard port & Unix socket loop prevention!
        let tcp_spec = LocalStreamSpec::tcp(
            "api",
            "127.0.0.1:18080".parse().unwrap(),
            LocalAllowedPeers::explicit(vec![peer.clone()]),
        );
        assert!(tcp_spec.to_stream_service_spec(&dg).is_ok());
        dg.add_forbidden_port(18080);
        assert!(tcp_spec.to_stream_service_spec(&dg).is_err());
        dg.remove_forbidden_port(18080);
        assert!(tcp_spec.to_stream_service_spec(&dg).is_ok());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut rnd = [0u8; 6];
            aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
                .unwrap();
            let dir = std::env::temp_dir().join(format!("hm-st-uds-{}", hex::encode(rnd)));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            let sock = dir.join("dial.sock");
            let uds_spec = LocalStreamSpec::unix(
                "api",
                sock.display().to_string(),
                LocalAllowedPeers::explicit(vec![peer.clone()]),
            );
            assert!(uds_spec.to_stream_service_spec(&dg).is_ok());
            // Claimed by DialGuard -> rejected fail-closed!
            let _g = dg.register_forbidden_unix_path(sock.clone());
            assert!(uds_spec.to_stream_service_spec(&dg).is_err());
            drop(_g);
            let _ = std::fs::remove_dir_all(&dir);
        }

        // Duplicate service slugs rejected.
        let dup = LocalStreamsFile::new(vec![
            LocalStreamSpec::tcp(
                "api",
                "127.0.0.1:18080".parse().unwrap(),
                LocalAllowedPeers::explicit(vec![peer.clone()]),
            ),
            LocalStreamSpec::tcp(
                "api",
                "127.0.0.1:18081".parse().unwrap(),
                LocalAllowedPeers::explicit(vec![peer.clone()]),
            ),
        ]);
        assert!(dup.to_stream_service_specs(&dg).is_err());

        // Exceeding MAX_PERSISTENT_STREAMS_PER_PEN (16) rejected.
        let too_many: Vec<LocalStreamSpec> = (0..=MAX_PERSISTENT_STREAMS_PER_PEN)
            .map(|i| {
                LocalStreamSpec::tcp(
                    format!("svc-{i:02}"),
                    format!("127.0.0.1:{}", 18100 + i).parse().unwrap(),
                    LocalAllowedPeers::explicit(vec![peer.clone()]),
                )
            })
            .collect();
        let over = LocalStreamsFile::new(too_many);
        assert!(over.to_stream_service_specs(&dg).is_err());

        // Default direct_only == true and proto == tcp when omitted in JSON!
        let minimal = format!(
            r#"{{"version":2,"streams":[{{"service":"ollama","target_addr":"127.0.0.1:11434","allowed_peers":["{peer}"]}}]}}"#
        );
        let parsed_default: LocalStreamsFile = serde_json::from_str(&minimal).unwrap();
        assert_eq!(parsed_default.streams[0].proto, StreamProto::Tcp);
        assert!(parsed_default.streams[0].direct_only);
        assert!(!parsed_default.streams[0].http_identity);
        assert!(parsed_default.to_stream_service_specs(&dg).is_ok());
    }

    #[test]
    fn v1_streams_file_lossless_upgrade_and_save_as_v2() {
        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let dir = std::env::temp_dir().join(format!("hm-streams-v1-ok-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = dir.join("streams.json");

        let peer_a = sample_peer_hex();
        let peer_b = sample_peer_hex();
        let v1_json = format!(
            r#"{{
                "version": 1,
                "streams": [
                    {{
                        "service": "relayed-api",
                        "target_tcp": "127.0.0.1:18080",
                        "allowed_peers": ["{}", "{peer_a}", "{peer_a}"],
                        "http_identity": true,
                        "allow_loopback_identity_headers": true,
                        "allow_relay": true,
                        "allow_sensitive_port": false,
                        "max_concurrent_streams": 64,
                        "max_streams_per_peer": 16,
                        "max_body_bytes": 134217728,
                        "upstream_response_header_timeout_secs": 60,
                        "log_requests": true
                    }},
                    {{
                        "service": "direct-ssh",
                        "target_tcp": "127.0.0.1:22",
                        "allowed_peers": ["{peer_b}"],
                        "allow_relay": false,
                        "allow_sensitive_port": true
                    }},
                    {{
                        "service": "uds-http",
                        "target_unix": "/tmp/v1-upgrade.sock",
                        "allowed_peers": ["{peer_a}"],
                        "http_identity": true
                    }}
                ]
            }}"#,
            peer_b.to_uppercase()
        );
        write_strict_owner_file(&path, v1_json.as_bytes(), MAX_LOCAL_STREAMS_FILE_BYTES).unwrap();

        let (loaded, src_ver) =
            LocalStreamsFile::load_from_file_optional_with_source_version(&path)
                .unwrap()
                .expect("streams.json exists");
        assert_eq!(src_ver, 1);
        assert_eq!(loaded.version, LOCAL_STREAMS_FILE_VERSION);
        assert_eq!(loaded.streams.len(), 3);

        let s0 = &loaded.streams[0];
        assert_eq!(s0.service, "relayed-api");
        assert_eq!(s0.target_addr, Some("127.0.0.1:18080".parse().unwrap()));
        assert_eq!(s0.target_unix, None);
        assert_eq!(s0.proto, StreamProto::Tcp);
        assert!(!s0.direct_only, "allow_relay: true must map to direct_only: false");
        assert!(s0.http_identity);
        let expected_peers = LocalAllowedPeers::explicit(vec![peer_a.clone(), peer_b.clone()]);
        assert_eq!(s0.allowed_peers, expected_peers);

        let s1 = &loaded.streams[1];
        assert_eq!(s1.service, "direct-ssh");
        assert_eq!(s1.target_addr, Some("127.0.0.1:22".parse().unwrap()));
        assert!(s1.direct_only, "allow_relay: false must map to direct_only: true");
        assert!(!s1.http_identity);

        let s2 = &loaded.streams[2];
        assert_eq!(s2.service, "uds-http");
        assert_eq!(s2.target_addr, None);
        assert_eq!(s2.target_unix.as_deref(), Some("/tmp/v1-upgrade.sock"));
        assert!(s2.direct_only, "omitted allow_relay must default to direct_only: true");
        assert!(s2.http_identity);

        // Saving persists v2 cleanly without any v1 keys AND preserves a 0600 `<path>.v1.bak`
        // backup of the exact original v1 bytes (`I-181`).
        let backup_path = super::super::shares_file::legacy_v1_backup_path(&path).unwrap();
        assert!(!backup_path.exists());
        loaded.save_to_file(&path).unwrap();

        assert!(backup_path.exists(), "expected streams.json.v1.bak to be created");
        assert_eq!(
            std::fs::read_to_string(&backup_path).unwrap(),
            v1_json,
            "streams.json.v1.bak must preserve exact original v1 bytes"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let bak_mode = std::fs::symlink_metadata(&backup_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(bak_mode, 0o600, "streams.json.v1.bak must have mode 0600");
        }

        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains("\"version\": 2"));
        assert!(saved.contains("\"target_addr\""));
        assert!(saved.contains("\"direct_only\""));
        assert!(!saved.contains("\"target_tcp\""));
        assert!(!saved.contains("\"allow_relay\""));
        assert!(!saved.contains("\"max_concurrent_streams\""));

        let (reloaded, reloaded_ver) =
            LocalStreamsFile::load_from_file_optional_with_source_version(&path)
                .unwrap()
                .expect("saved v2 streams.json exists");
        assert_eq!(reloaded_ver, LOCAL_STREAMS_FILE_VERSION);
        assert_eq!(reloaded, loaded);

        // Pre-existing valid .v1.bak is never overwritten; pre-existing symlink fails closed!
        let second_v1 = r#"{"version": 1, "streams": []}"#;
        write_strict_owner_file(&path, second_v1.as_bytes(), MAX_LOCAL_STREAMS_FILE_BYTES)
            .unwrap();
        loaded.save_to_file(&path).unwrap();
        assert_eq!(
            std::fs::read_to_string(&backup_path).unwrap(),
            v1_json,
            "existing streams.json.v1.bak must never be overwritten"
        );

        #[cfg(unix)]
        {
            let decoy = dir.join("decoy.txt");
            std::fs::write(&decoy, "KEEP_ME").unwrap();
            std::fs::remove_file(&backup_path).unwrap();
            write_strict_owner_file(&path, second_v1.as_bytes(), MAX_LOCAL_STREAMS_FILE_BYTES)
                .unwrap();
            std::os::unix::fs::symlink(&decoy, &backup_path).unwrap();
            let err = loaded
                .save_to_file(&path)
                .expect_err("symlink at streams.json.v1.bak must fail closed");
            assert!(
                matches!(err, HostdError::Config(_)) && err.to_string().contains("symlink"),
                "expected symlink rejection, got {err:?}"
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), second_v1);
            assert_eq!(std::fs::read_to_string(&decoy).unwrap(), "KEEP_ME");
            std::fs::remove_file(&backup_path).unwrap();
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v1_streams_file_fails_closed_with_legacy_schema_version_on_tightened_or_unopted_options() {
        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let dir = std::env::temp_dir().join(format!("hm-streams-v1-fail-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let peer = sample_peer_hex();

        let legacy_cases: Vec<(&str, &str, String)> = vec![
            (
                "un-opted loopback http_identity",
                "svc-http",
                format!(
                    r#"{{"version":1,"streams":[{{"service":"svc-http","target_tcp":"127.0.0.1:18080","allowed_peers":["{peer}"],"http_identity":true}}]}}"#
                ),
            ),
            (
                "un-opted sensitive port",
                "svc-ssh",
                format!(
                    r#"{{"version":1,"streams":[{{"service":"svc-ssh","target_tcp":"127.0.0.1:22","allowed_peers":["{peer}"]}}]}}"#
                ),
            ),
            (
                "tightened max_concurrent_streams",
                "svc-conc",
                format!(
                    r#"{{"version":1,"streams":[{{"service":"svc-conc","target_tcp":"127.0.0.1:18080","allowed_peers":["{peer}"],"max_concurrent_streams":4}}]}}"#
                ),
            ),
            (
                "tightened max_streams_per_peer",
                "svc-peer",
                format!(
                    r#"{{"version":1,"streams":[{{"service":"svc-peer","target_tcp":"127.0.0.1:18080","allowed_peers":["{peer}"],"max_streams_per_peer":2}}]}}"#
                ),
            ),
            (
                "tightened max_body_bytes",
                "svc-body",
                format!(
                    r#"{{"version":1,"streams":[{{"service":"svc-body","target_tcp":"127.0.0.1:18080","allowed_peers":["{peer}"],"max_body_bytes":1024}}]}}"#
                ),
            ),
            (
                "tightened upstream_response_header_timeout_secs",
                "svc-timeout",
                format!(
                    r#"{{"version":1,"streams":[{{"service":"svc-timeout","target_tcp":"127.0.0.1:18080","allowed_peers":["{peer}"],"upstream_response_header_timeout_secs":5}}]}}"#
                ),
            ),
        ];

        for (idx, (label, slug, raw)) in legacy_cases.iter().enumerate() {
            let p = dir.join(format!("legacy-{idx}.json"));
            write_strict_owner_file(&p, raw.as_bytes(), MAX_LOCAL_STREAMS_FILE_BYTES).unwrap();
            let err = LocalStreamsFile::load_from_file(&p).unwrap_err();
            assert!(
                matches!(err, HostdError::LegacySchemaVersion(_)),
                "{label}: expected HostdError::LegacySchemaVersion, got {err:?}"
            );
            let msg = err.to_string();
            assert!(
                msg.contains("version 1")
                    && msg.contains(slug)
                    && msg.contains("hogman apply")
                    && !msg.contains("hogman listen"),
                "{label}: expected actionable hogman apply error naming {slug:?}, got: {msg}"
            );
        }

        // Corrupt JSON, unknown v1 field, invalid v1 flags/zero limits, future version, bad mode,
        // and symlink MUST all fail closed with HostdError::Config (NEVER LegacySchemaVersion).
        for (idx, raw) in [
            "{not json".to_owned(),
            format!(
                r#"{{"version":1,"streams":[{{"service":"api","target_tcp":"127.0.0.1:18080","allowed_peers":["{peer}"],"bogus":true}}]}}"#
            ),
            format!(
                r#"{{"version":1,"streams":[{{"service":"api","target_tcp":"127.0.0.1:18080","allowed_peers":["{peer}"],"allow_loopback_identity_headers":true}}]}}"#
            ),
            format!(
                r#"{{"version":1,"streams":[{{"service":"api","target_tcp":"127.0.0.1:18080","allowed_peers":["{peer}"],"max_concurrent_streams":0}}]}}"#
            ),
            r#"{"version":99,"streams":[]}"#.to_owned(),
        ]
        .iter()
        .enumerate()
        {
            let p = dir.join(format!("corrupt-{idx}.json"));
            write_strict_owner_file(&p, raw.as_bytes(), MAX_LOCAL_STREAMS_FILE_BYTES).unwrap();
            let err = LocalStreamsFile::load_from_file(&p).unwrap_err();
            assert!(
                matches!(err, HostdError::Config(_)),
                "corrupt/unknown case {idx} must return HostdError::Config, got {err:?}"
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let legacy_p = dir.join("legacy-0.json");
            std::fs::set_permissions(&legacy_p, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(
                LocalStreamsFile::load_from_file(&legacy_p),
                Err(HostdError::Config(_))
            ));
            std::fs::set_permissions(&legacy_p, std::fs::Permissions::from_mode(0o600)).unwrap();

            let link_p = dir.join("legacy-0-link.json");
            std::os::unix::fs::symlink(&legacy_p, &link_p).unwrap();
            assert!(matches!(
                LocalStreamsFile::load_from_file(&link_p),
                Err(HostdError::Config(_))
            ));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn streams_file_v2_peer_identity_key_roundtrip_and_backwards_compat() {
        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let dir = std::env::temp_dir().join(format!("hm-streams-pi-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        // 1. Existing v2 JSON without `peer_identity_key` still parses cleanly and omits the
        //    field when serialized with `None`.
        let peer = sample_peer_hex();
        let v2_without_key = format!(
            r#"{{"version":2,"streams":[{{"service":"api-svc","target_addr":"127.0.0.1:18080","proto":"tcp","allowed_peers":["{peer}"],"direct_only":true,"http_identity":false}}]}}"#
        );
        let parsed: LocalStreamsFile = serde_json::from_str(&v2_without_key).unwrap();
        assert_eq!(parsed.streams[0].peer_identity_key, None);
        let reserialized = serde_json::to_string(&parsed).unwrap();
        assert!(!reserialized.contains("peer_identity_key"));

        // 2. Round-trip with `peer_identity_key: Some(...)` preserves exact v2 schema version.
        let sock_path = dir.join("addon.sock");
        let key_path = dir.join("peer_identity.key");
        let mut file = LocalStreamsFile::empty();
        file.upsert_stream(
            LocalStreamSpec::unix(
                "home-server",
                sock_path.display().to_string(),
                LocalAllowedPeers::All,
            )
            .with_peer_identity_key(key_path.display().to_string()),
        );
        let streams_path = dir.join("streams.json");
        file.save_to_file(&streams_path).unwrap();
        let loaded = LocalStreamsFile::load_from_file(&streams_path).unwrap();
        assert_eq!(loaded.version, LOCAL_STREAMS_FILE_VERSION);
        assert_eq!(
            loaded.streams[0].peer_identity_key.as_deref(),
            Some(key_path.to_str().unwrap())
        );

        #[cfg(unix)]
        {
            let runtime = loaded.to_stream_service_specs(&DialGuard::new()).unwrap();
            assert_eq!(runtime.len(), 1);
            assert_eq!(runtime[0].peer_identity_key.as_deref(), Some(key_path.as_path()));
        }
        #[cfg(not(unix))]
        {
            let err = loaded
                .to_stream_service_specs(&DialGuard::new())
                .unwrap_err();
            assert!(err.to_string().contains("not supported on Windows"));
        }

        // 3. `unix://` prefix on `peer_identity_key` fails closed.
        let bad_unix_url = LocalStreamSpec::unix(
            "bad-url",
            sock_path.display().to_string(),
            LocalAllowedPeers::All,
        )
        .with_peer_identity_key("unix:///tmp/peer_identity.key");
        assert!(bad_unix_url.to_stream_service_spec(&DialGuard::new()).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
