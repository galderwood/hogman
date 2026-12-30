//! Strictly local `0600` `O_NOFOLLOW` persistent listeners file
//! (`<state_dir>/pens/<gid_hex>/streams.json`, schema `version = 2`) for `hogman-hostd`.
//!
//! Stores BOTH TCP (`ALPN_STREAM`) and UDP / TCP+UDP (`ALPN_GAME`) persistent listeners
//! cleanly separated from `shares.json` so listener-only hosts never touch ACME, WebPKI, or
//! `ALPN_WEB` routing, while validating every `service` slug with strict `validate_share_slug`
//! (`3..=20` chars, no `--`, not reserved).

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use hogman_acme::ShareFqdn;
use hogman_dag::names::validate_share_slug;
use hogman_dag::{Ed25519PublicKey, GroupId};
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::share::{GameProtocol, is_denied_game_port};
use super::shares_file::{
    read_strict_owner_file, read_strict_owner_file_optional, write_strict_owner_file,
};
use crate::acl::AllowedPeers;
use crate::game_host::{GameListenerSpec, GameRegistrationSource, validate_game_listener_spec};
use crate::ssrf::{DialGuard, UpstreamPolicy, unmap_ip};
use crate::stream_host::{StreamServiceSpec, StreamTarget, validate_stream_service_spec};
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
    /// Optional pen slug used to derive canonical `<service>--<pen_slug>.<pen_apex>` bind FQDNs
    /// for `udp` / `tcp_udp` (`ALPN_GAME`) listeners even on UDP-only hosts with zero `shares.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pen_slug: Option<String>,
    /// Persistent TCP (`ALPN_STREAM`) and UDP / TCP+UDP (`ALPN_GAME`) listener specifications.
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
    /// `target_tcp` or `target_unix` must be `Some`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_tcp: Option<SocketAddr>,
    /// Absolute owner-only Unix socket path (`<= 103` bytes, never `unix://`; TCP only).
    /// Exactly one of `target_tcp` or `target_unix` must be `Some`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_unix: Option<String>,
    /// Transport protocol (`"tcp"` default -> `ALPN_STREAM`; `"udp"` / `"tcp_udp"` -> `ALPN_GAME`).
    #[serde(default)]
    pub proto: GameProtocol,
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
}

impl LocalStreamSpec {
    /// Constructs a persistent TCP (`ALPN_STREAM`) listener targeting a loopback TCP address.
    pub fn tcp(
        service: impl Into<String>,
        target_tcp: SocketAddr,
        allowed_peers: LocalAllowedPeers,
    ) -> Self {
        Self {
            service: service.into(),
            target_tcp: Some(target_tcp),
            target_unix: None,
            proto: GameProtocol::Tcp,
            allowed_peers: allowed_peers.normalized(),
            direct_only: true,
            http_identity: false,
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
            target_tcp: None,
            target_unix: Some(target_unix.into()),
            proto: GameProtocol::Tcp,
            allowed_peers: allowed_peers.normalized(),
            direct_only: true,
            http_identity: false,
        }
    }

    /// Constructs a persistent Direct-Only UDP (`ALPN_GAME`) listener targeting loopback UDP.
    pub fn udp(
        service: impl Into<String>,
        target_tcp: SocketAddr,
        allowed_peers: LocalAllowedPeers,
    ) -> Self {
        Self {
            service: service.into(),
            target_tcp: Some(target_tcp),
            target_unix: None,
            proto: GameProtocol::Udp,
            allowed_peers: allowed_peers.normalized(),
            direct_only: true,
            http_identity: false,
        }
    }

    /// Constructs a persistent Direct-Only TCP+UDP (`ALPN_GAME`) listener targeting loopback.
    pub fn tcp_udp(
        service: impl Into<String>,
        target_tcp: SocketAddr,
        allowed_peers: LocalAllowedPeers,
    ) -> Self {
        Self {
            service: service.into(),
            target_tcp: Some(target_tcp),
            target_unix: None,
            proto: GameProtocol::TcpUdp,
            allowed_peers: allowed_peers.normalized(),
            direct_only: true,
            http_identity: false,
        }
    }

    /// Sets `proto` on this spec.
    pub const fn with_proto(mut self, proto: GameProtocol) -> Self {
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

    /// Returns `true` iff this listener uses `ALPN_GAME` (`udp` or `tcp_udp`).
    #[inline]
    pub const fn is_game_protocol(&self) -> bool {
        matches!(self.proto, GameProtocol::Udp | GameProtocol::TcpUdp)
    }

    /// Validates a TCP (`proto == Tcp`) spec and converts it into a runtime [`StreamServiceSpec`].
    pub fn to_stream_service_spec(
        &self,
        dial_guard: &DialGuard,
        sealed_sidecar: bool,
    ) -> Result<StreamServiceSpec> {
        validate_share_slug(&self.service).map_err(|err| {
            HostdError::Config(format!(
                "invalid persistent listener slug {:?}: {err}",
                self.service
            ))
        })?;
        if self.is_game_protocol() {
            return Err(HostdError::Config(format!(
                "listener {:?} uses proto {:?}; use to_game_listener_spec instead of to_stream_service_spec",
                self.service, self.proto
            )));
        }

        let target = match (&self.target_tcp, &self.target_unix) {
            (Some(addr), None) => {
                if sealed_sidecar {
                    return Err(HostdError::Config(format!(
                        "sealed sidecar mode permits ONLY target_unix stream targets; listener {:?} target_tcp {addr} is forbidden",
                        self.service
                    )));
                }
                let canonical_ip = unmap_ip(addr.ip());
                if !canonical_ip.is_loopback() {
                    return Err(HostdError::Ssrf(format!(
                        "persistent listener {:?} target_tcp {addr} must be a loopback address",
                        self.service
                    )));
                }
                StreamTarget::LoopbackTcp(SocketAddr::new(canonical_ip, addr.port()))
            }
            (None, Some(raw_unix)) => {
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
                    "persistent listener {:?} must set exactly one of target_tcp or target_unix, not both",
                    self.service
                )));
            }
            (None, None) => {
                return Err(HostdError::Config(format!(
                    "persistent listener {:?} must set either target_tcp or target_unix",
                    self.service
                )));
            }
        };

        let allowed_peers = self.allowed_peers.to_allowed_peers(&self.service)?;
        let mut spec = StreamServiceSpec::new(self.service.clone(), target, allowed_peers);
        spec.direct_only = self.direct_only;
        spec.http_identity = self.http_identity;

        let (validated_service, canonical_target) =
            validate_stream_service_spec(&spec, dial_guard)?;
        spec.service = validated_service;
        spec.target = canonical_target;
        Ok(spec)
    }

    /// Validates a UDP / TCP+UDP (`proto == Udp | TcpUdp`) spec and converts it into a runtime
    /// [`GameListenerSpec`] with canonical bind FQDN `<service>--<pen_slug>.<pen_apex>`.
    pub fn to_game_listener_spec(
        &self,
        pen_slug: &str,
        pen_apex: &str,
        upstream_policy: UpstreamPolicy,
        dial_guard: &DialGuard,
        sealed_sidecar: bool,
    ) -> Result<GameListenerSpec> {
        validate_share_slug(&self.service).map_err(|err| {
            HostdError::Config(format!(
                "invalid persistent listener slug {:?}: {err}",
                self.service
            ))
        })?;
        if !self.is_game_protocol() {
            return Err(HostdError::Config(format!(
                "listener {:?} uses proto tcp; use to_stream_service_spec",
                self.service
            )));
        }
        if self.target_unix.is_some() {
            return Err(HostdError::Config(format!(
                "listener {:?}: proto {} does not support Unix socket targets (TCP-only)",
                self.service,
                self.proto.as_str()
            )));
        }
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
        let Some(addr) = self.target_tcp else {
            return Err(HostdError::Config(format!(
                "listener {:?}: proto {} requires target_tcp",
                self.service,
                self.proto.as_str()
            )));
        };
        if sealed_sidecar {
            return Err(HostdError::Config(format!(
                "sealed sidecar mode permits ONLY target_unix stream targets; UDP/TCP+UDP listener {:?} target_tcp {addr} is forbidden",
                self.service
            )));
        }
        let canonical_ip = unmap_ip(addr.ip());
        if !canonical_ip.is_loopback() && !upstream_policy.allow_lan_upstreams {
            return Err(HostdError::Ssrf(format!(
                "persistent listener {:?} target_tcp {addr} must be a loopback address",
                self.service
            )));
        }

        let allowed_peers = self.allowed_peers.to_allowed_peers(&self.service)?;
        let fqdn_raw = format!("{}--{pen_slug}.{pen_apex}", self.service);
        let parsed_fqdn = ShareFqdn::parse(&fqdn_raw, pen_apex).map_err(|err| {
            HostdError::Config(format!(
                "invalid bind FQDN {fqdn_raw:?} for listener {:?}: {err}",
                self.service
            ))
        })?;
        let spec = GameListenerSpec::new(
            self.service.clone(),
            parsed_fqdn.as_str().to_owned(),
            self.proto,
            SocketAddr::new(canonical_ip, addr.port()),
            allowed_peers,
        );
        let _ = validate_game_listener_spec(
            &spec,
            upstream_policy,
            dial_guard,
            GameRegistrationSource::Persistent,
            0,
        )?;
        Ok(spec)
    }

    /// Validates this listener spec lexically for operator-side `publish-shares` when targeting a
    /// sealed sidecar (`cfg.sealed_sidecar == true`), where the container's Unix socket parent
    /// directory (e.g. `/run/hogman-in/`) does not exist on the operator's workstation.
    pub fn validate_lexical_for_sidecar_publish(&self) -> Result<()> {
        validate_share_slug(&self.service).map_err(|err| {
            HostdError::Config(format!(
                "invalid persistent listener slug {:?}: {err}",
                self.service
            ))
        })?;
        if self.is_game_protocol() {
            return Err(HostdError::Config(format!(
                "sealed sidecar mode permits ONLY TCP target_unix stream listeners; listener {:?} proto {} is forbidden",
                self.service,
                self.proto.as_str()
            )));
        }
        match (&self.target_tcp, &self.target_unix) {
            (Some(addr), None) => {
                return Err(HostdError::Config(format!(
                    "sealed sidecar mode permits ONLY target_unix stream targets; listener {:?} target_tcp {addr} is forbidden",
                    self.service
                )));
            }
            (None, Some(raw_unix)) => {
                if raw_unix.starts_with("unix://") {
                    return Err(HostdError::Config(format!(
                        "persistent listener {:?} target_unix must be a raw absolute filesystem path, not a unix:// URL",
                        self.service
                    )));
                }
                let _ = crate::sidecar::validate_unix_socket_path(raw_unix)?;
            }
            (Some(_), Some(_)) => {
                return Err(HostdError::Config(format!(
                    "persistent listener {:?} must set exactly one of target_tcp or target_unix, not both",
                    self.service
                )));
            }
            (None, None) => {
                return Err(HostdError::Config(format!(
                    "persistent listener {:?} must set either target_tcp or target_unix",
                    self.service
                )));
            }
        }
        let allowed = self.allowed_peers.to_allowed_peers(&self.service)?;
        if self.http_identity && allowed.is_all() {
            return Err(HostdError::Config(format!(
                "listener '{}': allow = \"all\" cannot be combined with http_identity = true; list explicit @handle/device peers in allow",
                self.service
            )));
        }
        if let Some(addr) = self.target_tcp
            && allowed.is_all()
            && is_denied_game_port(addr.port())
        {
            return Err(HostdError::Config(format!(
                "listener '{}': allow = \"all\" is forbidden on sensitive port {}; list explicit @handle/device peers in allow",
                self.service,
                addr.port()
            )));
        }
        Ok(())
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
            pen_slug: None,
            streams,
        }
    }

    /// Creates a new v2 [`LocalStreamsFile`] tagged with `pen_slug`.
    pub fn with_pen_slug(pen_slug: Option<String>, streams: Vec<LocalStreamSpec>) -> Self {
        Self {
            version: LOCAL_STREAMS_FILE_VERSION,
            pen_slug,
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
    /// `O_NOFOLLOW` + owner-UID + `<= 256 KiB` checks.
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let raw = read_strict_owner_file(path, MAX_LOCAL_STREAMS_FILE_BYTES)?;
        parse_local_streams_json(path, &raw)
    }

    /// Loads a [`LocalStreamsFile`] if it exists, returning `Ok(None)` ONLY when `path`
    /// genuinely does not exist (`ENOENT`). Symlinks, bad permissions, wrong owner, oversized
    /// files, legacy v1 files, or malformed/unknown-field JSON all fail closed.
    pub fn load_from_file_optional(path: &Path) -> Result<Option<Self>> {
        let Some(raw) = read_strict_owner_file_optional(path, MAX_LOCAL_STREAMS_FILE_BYTES)? else {
            return Ok(None);
        };
        Ok(Some(parse_local_streams_json(path, &raw)?))
    }

    /// Atomically writes this [`LocalStreamsFile`] to `path` with strict `0600` permissions,
    /// `O_NOFOLLOW`, zero symlink traversal, and `<= 256 KiB` size enforcement.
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
        write_strict_owner_file(path, &bytes, MAX_LOCAL_STREAMS_FILE_BYTES)
    }

    /// Splits and validates every listener entry in this file into:
    /// - TCP (`ALPN_STREAM`) runtime [`StreamServiceSpec`]s, AND
    /// - UDP / TCP+UDP (`ALPN_GAME`) runtime [`GameListenerSpec`]s.
    ///
    /// Enforces `version == 2`, `MAX_PERSISTENT_STREAMS_PER_PEN`, unique `service` slugs across
    /// both planes, strict `validate_share_slug`, `sealed_sidecar` UDS-only policy,
    /// `allow = "all"` sensitive-port / `http_identity` bans, [`UpstreamPolicy`], and [`DialGuard`].
    pub fn to_listener_specs(
        &self,
        pen_slug_fallback: Option<&str>,
        pen_apex: &str,
        upstream_policy: UpstreamPolicy,
        dial_guard: &DialGuard,
        sealed_sidecar: bool,
    ) -> Result<(Vec<StreamServiceSpec>, Vec<GameListenerSpec>)> {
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

        let effective_pen_slug = self.pen_slug.as_deref().or(pen_slug_fallback);
        let mut tcp_out = Vec::new();
        let mut game_out = Vec::new();
        let mut seen_services = HashSet::with_capacity(self.streams.len());

        for spec in &self.streams {
            if !seen_services.insert(spec.service.clone()) {
                return Err(HostdError::Config(format!(
                    "duplicate persistent listener service {:?} in streams.json",
                    spec.service
                )));
            }
            if spec.is_game_protocol() {
                let Some(pen_slug) = effective_pen_slug else {
                    return Err(HostdError::Config(format!(
                        "UDP/TCP+UDP listener {:?} requires pen_slug in streams.json (or hostd pen_slug_binding) to derive its bind FQDN",
                        spec.service
                    )));
                };
                let game_spec = spec.to_game_listener_spec(
                    pen_slug,
                    pen_apex,
                    upstream_policy,
                    dial_guard,
                    sealed_sidecar,
                )?;
                game_out.push(game_spec);
            } else {
                let stream_spec = spec.to_stream_service_spec(dial_guard, sealed_sidecar)?;
                tcp_out.push(stream_spec);
            }
        }

        Ok((tcp_out, game_out))
    }

    /// Validates TCP-only listener files (convenience wrapper failing closed if any UDP/TCP+UDP
    /// entry is present without a `pen_slug` / `pen_apex`).
    pub fn to_stream_service_specs(
        &self,
        dial_guard: &DialGuard,
        sealed_sidecar: bool,
    ) -> Result<Vec<StreamServiceSpec>> {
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
            let runtime = spec.to_stream_service_spec(dial_guard, sealed_sidecar)?;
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

    /// Validates every entry in this file lexically for operator-side `publish-shares` against
    /// a sealed sidecar (`cfg.sealed_sidecar == true`) without requiring the container's Unix
    /// socket directory to exist on the operator's host filesystem.
    pub fn validate_lexical_for_sidecar_publish(&self) -> Result<()> {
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
        let mut seen_services = HashSet::with_capacity(self.streams.len());
        for spec in &self.streams {
            spec.validate_lexical_for_sidecar_publish()?;
            if !seen_services.insert(spec.service.clone()) {
                return Err(HostdError::Config(format!(
                    "duplicate persistent listener service {:?} in streams.json",
                    spec.service
                )));
            }
        }
        Ok(())
    }
}

fn parse_local_streams_json(path: &Path, raw: &str) -> Result<LocalStreamsFile> {
    // Check schema version before typed deserialization so unmigrated v1 files emit a clear
    // migration error rather than a raw serde unknown-field error.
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
            return Err(HostdError::Config(format!(
                "unsupported legacy local streams file {} version 1 (expected {LOCAL_STREAMS_FILE_VERSION}); re-run 'hogman apply' or 'hogman listen' to migrate to v0.2.15 format",
                path.display()
            )));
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
    Ok(parsed)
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
        let mut file = LocalStreamsFile::with_pen_slug(Some("homepen".to_owned()), Vec::new());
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
        assert_eq!(loaded.pen_slug.as_deref(), Some("homepen"));
        assert_eq!(loaded.streams.len(), 2);
        assert_eq!(
            loaded.streams[0].allowed_peers.explicit_peers().unwrap().len(),
            2
        );
        assert!(loaded.streams[1].allowed_peers.is_all());

        let dg = DialGuard::new();
        let (tcp_specs, game_specs) = loaded
            .to_listener_specs(None, "pens.example", UpstreamPolicy::default(), &dg, false)
            .unwrap();
        assert_eq!(tcp_specs.len(), 1);
        assert_eq!(tcp_specs[0].service, "api-svc");
        assert_eq!(game_specs.len(), 1);
        assert_eq!(game_specs[0].service, "valheim");
        assert_eq!(game_specs[0].fqdn, "valheim--homepen.pens.example");
        assert_eq!(game_specs[0].protocol, GameProtocol::Udp);
        assert!(game_specs[0].allowed_peers.is_all());

        // Legacy version 1 file fails closed with actionable migration hint!
        let v1_path = dir.join("streams-v1.json");
        let v1_json = format!(
            r#"{{"version":1,"streams":[{{"service":"api","target_tcp":"127.0.0.1:18080","allowed_peers":["{peer_a}"],"allow_relay":true}}]}}"#
        );
        write_strict_owner_file(&v1_path, v1_json.as_bytes(), MAX_LOCAL_STREAMS_FILE_BYTES)
            .unwrap();
        let v1_err = LocalStreamsFile::load_from_file(&v1_path).unwrap_err();
        assert!(
            v1_err.to_string().contains("version 1") && v1_err.to_string().contains("hogman apply"),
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
    fn streams_file_validation_enforces_schema_caps_slugs_sealed_sidecar_and_dial_guard() {
        let peer = sample_peer_hex();
        let dg = DialGuard::new();

        // Unknown fields (including removed v1 knobs) rejected (deny_unknown_fields).
        for unknown_json in [
            format!(
                r#"{{"version":2,"streams":[{{"service":"api","target_tcp":"127.0.0.1:18080","allowed_peers":["{peer}"],"bogus":true}}]}}"#
            ),
            format!(
                r#"{{"version":2,"streams":[{{"service":"api","target_tcp":"127.0.0.1:18080","allowed_peers":["{peer}"],"allow_relay":true}}]}}"#
            ),
            format!(
                r#"{{"version":2,"streams":[{{"service":"api","target_tcp":"127.0.0.1:18080","allowed_peers":["{peer}"],"max_body_bytes":1024}}]}}"#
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
                r#"{{"version":2,"streams":[{{"service":"api","target_tcp":"127.0.0.1:18080","allowed_peers":{bad_allow_str}}}]}}"#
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
                f.to_stream_service_specs(&dg, false).is_err(),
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
            assert!(f.to_stream_service_specs(&dg, false).is_err());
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
                tcp_sens.to_stream_service_spec(&dg, false).is_err(),
                "allow=all on TCP sensitive port {sensitive_port} must fail closed"
            );
            let udp_sens = LocalStreamSpec::udp(
                "sens-udp",
                SocketAddr::from(([127, 0, 0, 1], sensitive_port)),
                LocalAllowedPeers::All,
            );
            assert!(
                udp_sens
                    .to_game_listener_spec(
                        "homepen",
                        "pens.example",
                        UpstreamPolicy::default(),
                        &dg,
                        false
                    )
                    .is_err(),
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
        assert!(all_http.to_stream_service_spec(&dg, false).is_err());

        // 3. Explicit peers + http_identity = true on loopback TCP is valid at hostd layer!
        let exp_http = LocalStreamSpec::tcp(
            "api",
            "127.0.0.1:18080".parse().unwrap(),
            LocalAllowedPeers::explicit(vec![peer.clone()]),
        )
        .with_http_identity(true);
        assert!(exp_http.to_stream_service_spec(&dg, false).is_ok());

        // 4. UDP/TCP+UDP forbids target_unix, direct_only = false, and http_identity = true!
        let udp_relay = LocalStreamSpec::udp(
            "game",
            "127.0.0.1:2456".parse().unwrap(),
            LocalAllowedPeers::All,
        )
        .with_direct_only(false);
        assert!(
            udp_relay
                .to_game_listener_spec(
                    "homepen",
                    "pens.example",
                    UpstreamPolicy::default(),
                    &dg,
                    false
                )
                .is_err()
        );
        let udp_http = LocalStreamSpec::udp(
            "game",
            "127.0.0.1:2456".parse().unwrap(),
            LocalAllowedPeers::explicit(vec![peer.clone()]),
        )
        .with_http_identity(true);
        assert!(
            udp_http
                .to_game_listener_spec(
                    "homepen",
                    "pens.example",
                    UpstreamPolicy::default(),
                    &dg,
                    false
                )
                .is_err()
        );
        let mut udp_unix = LocalStreamSpec::unix(
            "game",
            "/tmp/game.sock",
            LocalAllowedPeers::explicit(vec![peer.clone()]),
        );
        udp_unix.proto = GameProtocol::Udp;
        assert!(
            udp_unix
                .to_game_listener_spec(
                    "homepen",
                    "pens.example",
                    UpstreamPolicy::default(),
                    &dg,
                    false
                )
                .is_err()
        );

        // Exactly one of target_tcp / target_unix required, and unix:// strings forbidden.
        let mut both = LocalStreamSpec::tcp(
            "api",
            "127.0.0.1:18080".parse().unwrap(),
            LocalAllowedPeers::explicit(vec![peer.clone()]),
        );
        both.target_unix = Some("/tmp/api.sock".to_owned());
        assert!(both.to_stream_service_spec(&dg, false).is_err());

        let mut neither = LocalStreamSpec::tcp(
            "api",
            "127.0.0.1:18080".parse().unwrap(),
            LocalAllowedPeers::explicit(vec![peer.clone()]),
        );
        neither.target_tcp = None;
        assert!(neither.to_stream_service_spec(&dg, false).is_err());

        let unix_url = LocalStreamSpec::unix(
            "api",
            "unix:///tmp/api.sock",
            LocalAllowedPeers::explicit(vec![peer.clone()]),
        );
        assert!(unix_url.to_stream_service_spec(&dg, false).is_err());

        // sealed_sidecar rejects target_tcp fail-closed!
        let tcp_spec = LocalStreamSpec::tcp(
            "api",
            "127.0.0.1:18080".parse().unwrap(),
            LocalAllowedPeers::explicit(vec![peer.clone()]),
        );
        assert!(tcp_spec.to_stream_service_spec(&dg, false).is_ok());
        assert!(tcp_spec.to_stream_service_spec(&dg, true).is_err());

        // Dynamic DialGuard port & Unix socket loop prevention!
        dg.add_forbidden_port(18080);
        assert!(tcp_spec.to_stream_service_spec(&dg, false).is_err());
        dg.remove_forbidden_port(18080);
        assert!(tcp_spec.to_stream_service_spec(&dg, false).is_ok());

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
            // Allowed in sealed_sidecar when not claimed by a dial.
            assert!(uds_spec.to_stream_service_spec(&dg, true).is_ok());
            // Claimed by DialGuard -> rejected fail-closed!
            let _g = dg.register_forbidden_unix_path(sock.clone());
            assert!(uds_spec.to_stream_service_spec(&dg, false).is_err());
            assert!(uds_spec.to_stream_service_spec(&dg, true).is_err());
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
        assert!(dup.to_stream_service_specs(&dg, false).is_err());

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
        assert!(over.to_stream_service_specs(&dg, false).is_err());

        // Default direct_only == true and proto == tcp when omitted in JSON!
        let minimal = format!(
            r#"{{"version":2,"streams":[{{"service":"ollama","target_tcp":"127.0.0.1:11434","allowed_peers":["{peer}"]}}]}}"#
        );
        let parsed_default: LocalStreamsFile = serde_json::from_str(&minimal).unwrap();
        assert_eq!(parsed_default.streams[0].proto, GameProtocol::Tcp);
        assert!(parsed_default.streams[0].direct_only);
        assert!(!parsed_default.streams[0].http_identity);
        assert!(parsed_default.to_stream_service_specs(&dg, false).is_ok());
    }
}
