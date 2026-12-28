//! Strictly local `0600` `O_NOFOLLOW` persistent `ALPN_STREAM` listeners file
//! (`<state_dir>/pens/<gid_hex>/streams.json`) for `hogman-hostd` (`RT-3`, `RT-5`, `RT-7`, `RT-8`).
//!
//! Kept completely separate from `shares.json` so stream-only hosts never touch ACME,
//! WebPKI, or `ALPN_WEB` routing, while validating every `service` slug with strict
//! `validate_share_slug` (`3..=20` chars, no `--`, not reserved) so future `HostShareKind::Stream`
//! discovery maps 1:1 with zero slug mismatch.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use hogman_dag::names::validate_share_slug;
use hogman_dag::{Ed25519PublicKey, GroupId};
use serde::{Deserialize, Serialize};

use super::shares_file::{
    read_strict_owner_file, read_strict_owner_file_optional, write_strict_owner_file,
};
use crate::ssrf::{DialGuard, unmap_ip};
use crate::stream_host::{
    DEFAULT_STREAM_IDLE_TIMEOUT, DEFAULT_STREAM_MAX_BODY_BYTES, DEFAULT_STREAM_MAX_CONCURRENT,
    DEFAULT_STREAM_MAX_PER_PEER, DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS,
    MAX_STREAM_MAX_BODY_BYTES, MAX_STREAM_MAX_CONCURRENT, MAX_STREAM_MAX_PER_PEER,
    MAX_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS,
    MIN_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS, StreamServiceSpec, StreamTarget,
    validate_stream_service_spec,
};
use crate::{HostdError, Result};

/// Current schema version for [`LocalStreamsFile`].
pub const LOCAL_STREAMS_FILE_VERSION: u32 = 1;

/// Maximum persistent `ALPN_STREAM` listeners allowed per pen (`RT-3`).
pub const MAX_PERSISTENT_STREAMS_PER_PEN: usize = 16;

/// Maximum allowed size of a local `streams.json` file (`256 KiB`).
pub const MAX_LOCAL_STREAMS_FILE_BYTES: u64 = 256 * 1024;

/// Maximum allowed remote peers per persistent `ALPN_STREAM` listener (`128`).
pub const MAX_STREAM_ALLOWED_PEERS: usize = 128;

const fn default_max_concurrent_streams() -> usize {
    DEFAULT_STREAM_MAX_CONCURRENT
}

const fn default_max_streams_per_peer() -> usize {
    DEFAULT_STREAM_MAX_PER_PEER
}

const fn default_max_body_bytes() -> u64 {
    DEFAULT_STREAM_MAX_BODY_BYTES
}

const fn default_upstream_response_header_timeout_secs() -> u64 {
    DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS
}

/// Returns the default per-pen `0600` `streams.json` path (`<state_dir>/pens/<gid_hex>/streams.json`).
pub fn default_streams_file_path(state_dir: &Path, group_id: &GroupId) -> PathBuf {
    state_dir
        .join("pens")
        .join(group_id.to_hex())
        .join("streams.json")
}

/// Per-pen local `streams.json` schema (`0600 | O_NOFOLLOW`, `<= 256 KiB`, `deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalStreamsFile {
    /// Schema version (must equal [`LOCAL_STREAMS_FILE_VERSION`] = `1`).
    pub version: u32,
    /// Persistent `ALPN_STREAM` service specifications hosted for this pen.
    #[serde(default)]
    pub streams: Vec<LocalStreamSpec>,
}

impl Default for LocalStreamsFile {
    fn default() -> Self {
        Self::empty()
    }
}

/// A single persistent `ALPN_STREAM` service entry in [`LocalStreamsFile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalStreamSpec {
    /// Strict share slug (`3..=20` chars, `[a-z0-9-]`, no `--`, not reserved).
    pub service: String,
    /// Loopback TCP target (`127.0.0.1:<port>` or `[::1]:<port>`). Exactly one of
    /// `target_tcp` or `target_unix` must be `Some`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_tcp: Option<SocketAddr>,
    /// Absolute owner-only Unix socket path (`<= 103` bytes, never `unix://`). Exactly one of
    /// `target_tcp` or `target_unix` must be `Some`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_unix: Option<String>,
    /// Default-deny allowlist of exact 64-hex Ed25519 peer public keys (`1..=128`, no `"*"`).
    pub allowed_peers: Vec<String>,
    /// Bridge strictly one HTTP/1.1 request per QUIC bi-stream with verified GMK-free
    /// `X-Hogman-*` identity headers (default `false`).
    #[serde(default)]
    pub http_identity: bool,
    /// Explicit opt-in required to combine `http_identity = true` with `target_tcp`
    /// (requires `http_identity == true`).
    #[serde(default)]
    pub allow_loopback_identity_headers: bool,
    /// Permit relayed fallback through `hogman-relay` (default `false` = direct-only).
    #[serde(default)]
    pub allow_relay: bool,
    /// Explicitly allow exposing a privileged or D-92 sensitive loopback TCP port (default `false`).
    #[serde(default)]
    pub allow_sensitive_port: bool,
    /// Maximum total concurrent streams for this service (`1..=256`, default `32`).
    #[serde(default = "default_max_concurrent_streams")]
    pub max_concurrent_streams: usize,
    /// Maximum concurrent streams per remote peer (`1..=64`, `<= max_concurrent_streams`, default `8`).
    #[serde(default = "default_max_streams_per_peer")]
    pub max_streams_per_peer: usize,
    /// Maximum HTTP/1.1 request body size in bytes (`1..=512 MiB`, default `64 MiB`).
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: u64,
    /// Bounded HTTP/1.1 upstream response-header timeout in seconds (`1..=600`, default `30 s`).
    #[serde(default = "default_upstream_response_header_timeout_secs")]
    pub upstream_response_header_timeout_secs: u64,
    /// Opt-in privacy-safe request/stream observability logging (default `false`).
    #[serde(default)]
    pub log_requests: bool,
}

impl LocalStreamSpec {
    /// Constructs a persistent stream spec targeting a loopback TCP address with fail-closed defaults.
    pub fn tcp(
        service: impl Into<String>,
        target_tcp: SocketAddr,
        allowed_peers: Vec<String>,
    ) -> Self {
        Self {
            service: service.into(),
            target_tcp: Some(target_tcp),
            target_unix: None,
            allowed_peers: normalize_allowed_peers_strings(allowed_peers),
            http_identity: false,
            allow_loopback_identity_headers: false,
            allow_relay: false,
            allow_sensitive_port: false,
            max_concurrent_streams: DEFAULT_STREAM_MAX_CONCURRENT,
            max_streams_per_peer: DEFAULT_STREAM_MAX_PER_PEER,
            max_body_bytes: DEFAULT_STREAM_MAX_BODY_BYTES,
            upstream_response_header_timeout_secs:
                DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS,
            log_requests: false,
        }
    }

    /// Constructs a persistent stream spec targeting an owner-only Unix domain socket with
    /// fail-closed defaults.
    pub fn unix(
        service: impl Into<String>,
        target_unix: impl Into<String>,
        allowed_peers: Vec<String>,
    ) -> Self {
        Self {
            service: service.into(),
            target_tcp: None,
            target_unix: Some(target_unix.into()),
            allowed_peers: normalize_allowed_peers_strings(allowed_peers),
            http_identity: false,
            allow_loopback_identity_headers: false,
            allow_relay: false,
            allow_sensitive_port: false,
            max_concurrent_streams: DEFAULT_STREAM_MAX_CONCURRENT,
            max_streams_per_peer: DEFAULT_STREAM_MAX_PER_PEER,
            max_body_bytes: DEFAULT_STREAM_MAX_BODY_BYTES,
            upstream_response_header_timeout_secs:
                DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS,
            log_requests: false,
        }
    }

    /// Validates this spec against strict share slug grammar, `sealed_sidecar` policy,
    /// [`DialGuard`], and [`validate_stream_service_spec`], converting it into a runtime
    /// [`StreamServiceSpec`].
    pub fn to_stream_service_spec(
        &self,
        dial_guard: &DialGuard,
        sealed_sidecar: bool,
    ) -> Result<StreamServiceSpec> {
        validate_share_slug(&self.service).map_err(|err| {
            HostdError::Config(format!(
                "invalid persistent stream service slug {:?}: {err}",
                self.service
            ))
        })?;

        let target = match (&self.target_tcp, &self.target_unix) {
            (Some(addr), None) => {
                if sealed_sidecar {
                    return Err(HostdError::Config(format!(
                        "sealed sidecar mode permits ONLY target_unix stream targets; stream {:?} target_tcp {addr} is forbidden",
                        self.service
                    )));
                }
                let canonical_ip = unmap_ip(addr.ip());
                if !canonical_ip.is_loopback() {
                    return Err(HostdError::Ssrf(format!(
                        "persistent stream {:?} target_tcp {addr} must be a loopback address",
                        self.service
                    )));
                }
                StreamTarget::LoopbackTcp(SocketAddr::new(canonical_ip, addr.port()))
            }
            (None, Some(raw_unix)) => {
                if raw_unix.starts_with("unix://") {
                    return Err(HostdError::Config(format!(
                        "persistent stream {:?} target_unix must be a raw absolute filesystem path, not a unix:// URL",
                        self.service
                    )));
                }
                StreamTarget::UnixSocket(PathBuf::from(raw_unix))
            }
            (Some(_), Some(_)) => {
                return Err(HostdError::Config(format!(
                    "persistent stream {:?} must set exactly one of target_tcp or target_unix, not both",
                    self.service
                )));
            }
            (None, None) => {
                return Err(HostdError::Config(format!(
                    "persistent stream {:?} must set either target_tcp or target_unix",
                    self.service
                )));
            }
        };

        if self.allowed_peers.is_empty() {
            return Err(HostdError::Config(format!(
                "persistent stream {:?} requires at least one allowed peer (default-deny)",
                self.service
            )));
        }
        if self.allowed_peers.len() > MAX_STREAM_ALLOWED_PEERS {
            return Err(HostdError::Config(format!(
                "persistent stream {:?} allowed_peers count {} exceeds maximum ({MAX_STREAM_ALLOWED_PEERS})",
                self.service,
                self.allowed_peers.len()
            )));
        }

        let mut allowed_peers = HashSet::with_capacity(self.allowed_peers.len());
        for raw_peer in &self.allowed_peers {
            if raw_peer.trim() == "*" {
                return Err(HostdError::Config(format!(
                    "persistent stream {:?} wildcard '*' in allowed_peers is forbidden (explicit 64-hex Ed25519 pubkeys only)",
                    self.service
                )));
            }
            if raw_peer.len() != 64 || !raw_peer.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(HostdError::Config(format!(
                    "persistent stream {:?} allowed_peers entry {:?} must be an exact 64-hex Ed25519 public key",
                    self.service, raw_peer
                )));
            }
            let pk = Ed25519PublicKey::from_hex(&raw_peer.to_ascii_lowercase()).map_err(|err| {
                HostdError::Config(format!(
                    "persistent stream {:?} invalid allowed_peers entry {:?}: {err}",
                    self.service, raw_peer
                ))
            })?;
            pk.validate().map_err(|err| {
                HostdError::Config(format!(
                    "persistent stream {:?} invalid Ed25519 public key {:?}: {err}",
                    self.service, raw_peer
                ))
            })?;
            allowed_peers.insert(pk);
        }

        let mut spec = StreamServiceSpec::new(self.service.clone(), target, allowed_peers);
        spec.allow_relay = self.allow_relay;
        spec.allow_sensitive_port = self.allow_sensitive_port;
        spec.max_concurrent_streams = self.max_concurrent_streams;
        spec.max_streams_per_peer = self.max_streams_per_peer;
        spec.http_identity = self.http_identity;
        spec.allow_loopback_identity_headers = self.allow_loopback_identity_headers;
        spec.max_body_bytes = self.max_body_bytes;
        spec.upstream_response_header_timeout_secs = self.upstream_response_header_timeout_secs;
        spec.log_requests = self.log_requests;

        let (validated_service, canonical_target) =
            validate_stream_service_spec(&spec, dial_guard)?;
        spec.service = validated_service;
        spec.target = canonical_target;
        Ok(spec)
    }

    /// Validates this stream spec lexically for operator-side `publish-shares` when targeting a
    /// sealed sidecar (`cfg.sealed_sidecar == true`), where the container's Unix socket parent
    /// directory (e.g. `/run/hogman-in/`) does not exist on the operator's workstation.
    pub fn validate_lexical_for_sidecar_publish(&self) -> Result<()> {
        validate_share_slug(&self.service).map_err(|err| {
            HostdError::Config(format!(
                "invalid persistent stream service slug {:?}: {err}",
                self.service
            ))
        })?;
        match (&self.target_tcp, &self.target_unix) {
            (Some(addr), None) => {
                return Err(HostdError::Config(format!(
                    "sealed sidecar mode permits ONLY target_unix stream targets; stream {:?} target_tcp {addr} is forbidden",
                    self.service
                )));
            }
            (None, Some(raw_unix)) => {
                if raw_unix.starts_with("unix://") {
                    return Err(HostdError::Config(format!(
                        "persistent stream {:?} target_unix must be a raw absolute filesystem path, not a unix:// URL",
                        self.service
                    )));
                }
                let _ = crate::sidecar::validate_unix_socket_path(raw_unix)?;
            }
            (Some(_), Some(_)) => {
                return Err(HostdError::Config(format!(
                    "persistent stream {:?} must set exactly one of target_tcp or target_unix, not both",
                    self.service
                )));
            }
            (None, None) => {
                return Err(HostdError::Config(format!(
                    "persistent stream {:?} must set either target_tcp or target_unix",
                    self.service
                )));
            }
        }
        if self.allowed_peers.is_empty() {
            return Err(HostdError::Config(format!(
                "persistent stream {:?} requires at least one allowed peer (default-deny)",
                self.service
            )));
        }
        if self.allowed_peers.len() > MAX_STREAM_ALLOWED_PEERS {
            return Err(HostdError::Config(format!(
                "persistent stream {:?} allowed_peers count {} exceeds maximum ({MAX_STREAM_ALLOWED_PEERS})",
                self.service,
                self.allowed_peers.len()
            )));
        }
        for raw_peer in &self.allowed_peers {
            if raw_peer.trim() == "*" {
                return Err(HostdError::Config(format!(
                    "persistent stream {:?} wildcard '*' in allowed_peers is forbidden (explicit 64-hex Ed25519 pubkeys only)",
                    self.service
                )));
            }
            if raw_peer.len() != 64 || !raw_peer.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(HostdError::Config(format!(
                    "persistent stream {:?} allowed_peers entry {:?} must be an exact 64-hex Ed25519 public key",
                    self.service, raw_peer
                )));
            }
            let pk = Ed25519PublicKey::from_hex(&raw_peer.to_ascii_lowercase()).map_err(|err| {
                HostdError::Config(format!(
                    "persistent stream {:?} invalid allowed_peers entry {:?}: {err}",
                    self.service, raw_peer
                ))
            })?;
            pk.validate().map_err(|err| {
                HostdError::Config(format!(
                    "persistent stream {:?} invalid Ed25519 public key {:?}: {err}",
                    self.service, raw_peer
                ))
            })?;
        }
        if self.max_concurrent_streams == 0
            || self.max_concurrent_streams > MAX_STREAM_MAX_CONCURRENT
        {
            return Err(HostdError::Config(format!(
                "stream service max_concurrent_streams must be in 1..={MAX_STREAM_MAX_CONCURRENT}, got {}",
                self.max_concurrent_streams
            )));
        }
        if self.max_streams_per_peer == 0 || self.max_streams_per_peer > MAX_STREAM_MAX_PER_PEER {
            return Err(HostdError::Config(format!(
                "stream service max_streams_per_peer must be in 1..={MAX_STREAM_MAX_PER_PEER}, got {}",
                self.max_streams_per_peer
            )));
        }
        if self.max_streams_per_peer > self.max_concurrent_streams {
            return Err(HostdError::Config(format!(
                "stream service max_streams_per_peer ({}) must not exceed max_concurrent_streams ({})",
                self.max_streams_per_peer, self.max_concurrent_streams
            )));
        }
        if self.allow_loopback_identity_headers && !self.http_identity {
            return Err(HostdError::Config(
                "allow_loopback_identity_headers requires http_identity = true".to_owned(),
            ));
        }
        if self.max_body_bytes == 0 || self.max_body_bytes > MAX_STREAM_MAX_BODY_BYTES {
            return Err(HostdError::Config(format!(
                "stream service max_body_bytes must be in 1..={MAX_STREAM_MAX_BODY_BYTES}, got {}",
                self.max_body_bytes
            )));
        }
        if !(MIN_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS
            ..=MAX_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS)
            .contains(&self.upstream_response_header_timeout_secs)
        {
            return Err(HostdError::Config(format!(
                "stream service upstream_response_header_timeout_secs must be in {MIN_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS}..={MAX_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS}, got {}",
                self.upstream_response_header_timeout_secs
            )));
        }
        if std::time::Duration::from_secs(self.upstream_response_header_timeout_secs)
            > DEFAULT_STREAM_IDLE_TIMEOUT
        {
            return Err(HostdError::Config(format!(
                "stream service upstream_response_header_timeout_secs ({}) must not exceed idle_timeout ({}s)",
                self.upstream_response_header_timeout_secs,
                DEFAULT_STREAM_IDLE_TIMEOUT.as_secs()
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
    /// Creates a new v1 [`LocalStreamsFile`].
    pub fn new(streams: Vec<LocalStreamSpec>) -> Self {
        Self {
            version: LOCAL_STREAMS_FILE_VERSION,
            streams,
        }
    }

    /// Creates an empty v1 [`LocalStreamsFile`].
    pub fn empty() -> Self {
        Self::new(Vec::new())
    }

    /// Inserts or replaces a persistent stream entry keyed by `service`, normalizing and
    /// deduplicating `allowed_peers` in deterministic sorted order.
    pub fn upsert_stream(&mut self, mut spec: LocalStreamSpec) {
        spec.allowed_peers = normalize_allowed_peers_strings(spec.allowed_peers);
        if let Some(existing) = self.streams.iter_mut().find(|s| s.service == spec.service) {
            *existing = spec;
        } else {
            self.streams.push(spec);
        }
        self.streams.sort_by(|a, b| a.service.cmp(&b.service));
    }

    /// Removes a persistent stream entry matched by `service`, returning `true` if removed.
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
    /// files, or malformed/unknown-field JSON all fail closed.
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
                "refusing to write LocalStreamsFile with {} streams (maximum {MAX_PERSISTENT_STREAMS_PER_PEN} per pen)",
                self.streams.len()
            )));
        }
        let bytes = serde_json::to_vec_pretty(self).map_err(|err| {
            HostdError::Config(format!("failed to serialize local streams file: {err}"))
        })?;
        write_strict_owner_file(path, &bytes, MAX_LOCAL_STREAMS_FILE_BYTES)
    }

    /// Validates every entry in this file against `MAX_PERSISTENT_STREAMS_PER_PEN`, unique
    /// `service` slugs, strict `validate_share_slug`, `sealed_sidecar` UDS-only policy,
    /// [`DialGuard`], and [`validate_stream_service_spec`], converting them to runtime
    /// [`StreamServiceSpec`]s.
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
                "persistent stream count {} exceeds maximum ({MAX_PERSISTENT_STREAMS_PER_PEN}) per pen",
                self.streams.len()
            )));
        }

        let mut out = Vec::with_capacity(self.streams.len());
        let mut seen_services = HashSet::with_capacity(self.streams.len());
        for spec in &self.streams {
            let runtime = spec.to_stream_service_spec(dial_guard, sealed_sidecar)?;
            if !seen_services.insert(runtime.service.clone()) {
                return Err(HostdError::Config(format!(
                    "duplicate persistent stream service {:?} in streams.json",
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
                "persistent stream count {} exceeds maximum ({MAX_PERSISTENT_STREAMS_PER_PEN}) per pen",
                self.streams.len()
            )));
        }
        let mut seen_services = HashSet::with_capacity(self.streams.len());
        for spec in &self.streams {
            spec.validate_lexical_for_sidecar_publish()?;
            if !seen_services.insert(spec.service.clone()) {
                return Err(HostdError::Config(format!(
                    "duplicate persistent stream service {:?} in streams.json",
                    spec.service
                )));
            }
        }
        Ok(())
    }
}

fn parse_local_streams_json(path: &Path, raw: &str) -> Result<LocalStreamsFile> {
    let parsed: LocalStreamsFile = serde_json::from_str(raw).map_err(|err| {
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

        assert!(LocalStreamsFile::load_from_file_optional(&path).unwrap().is_none());

        let peer_a = sample_peer_hex();
        let peer_b = sample_peer_hex();
        let mut file = LocalStreamsFile::empty();
        file.upsert_stream(LocalStreamSpec::tcp(
            "api-svc",
            "127.0.0.1:18080".parse().unwrap(),
            vec![peer_b.to_uppercase(), peer_a.clone(), peer_a.clone()],
        ));
        file.save_to_file(&path).unwrap();

        let loaded = LocalStreamsFile::load_from_file_optional(&path)
            .unwrap()
            .expect("streams.json exists");
        assert_eq!(loaded.version, LOCAL_STREAMS_FILE_VERSION);
        assert_eq!(loaded.streams.len(), 1);
        assert_eq!(loaded.streams[0].allowed_peers.len(), 2);

        let dg = DialGuard::new();
        let specs = loaded.to_stream_service_specs(&dg, false).unwrap();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].service, "api-svc");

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

        // Unknown fields rejected (deny_unknown_fields).
        let with_unknown = format!(
            r#"{{"version":1,"streams":[{{"service":"api","target_tcp":"127.0.0.1:18080","allowed_peers":["{peer}"],"bogus":true}}]}}"#
        );
        assert!(serde_json::from_str::<LocalStreamsFile>(&with_unknown).is_err());

        // Reserved or `--` or >20-char share slugs rejected.
        for bad_slug in ["admin", "home", "ns1", "foo--bar", "a", "this-slug-is-way-too-long-21"] {
            let f = LocalStreamsFile::new(vec![LocalStreamSpec::tcp(
                bad_slug,
                "127.0.0.1:18080".parse().unwrap(),
                vec![peer.clone()],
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
                bad_peers,
            )]);
            assert!(f.to_stream_service_specs(&dg, false).is_err());
        }

        // Exactly one of target_tcp / target_unix required, and unix:// strings forbidden.
        let mut both = LocalStreamSpec::tcp(
            "api",
            "127.0.0.1:18080".parse().unwrap(),
            vec![peer.clone()],
        );
        both.target_unix = Some("/tmp/api.sock".to_owned());
        assert!(both.to_stream_service_spec(&dg, false).is_err());

        let mut neither = LocalStreamSpec::tcp(
            "api",
            "127.0.0.1:18080".parse().unwrap(),
            vec![peer.clone()],
        );
        neither.target_tcp = None;
        assert!(neither.to_stream_service_spec(&dg, false).is_err());

        let unix_url = LocalStreamSpec::unix("api", "unix:///tmp/api.sock", vec![peer.clone()]);
        assert!(unix_url.to_stream_service_spec(&dg, false).is_err());

        // sealed_sidecar rejects target_tcp fail-closed!
        let tcp_spec = LocalStreamSpec::tcp(
            "api",
            "127.0.0.1:18080".parse().unwrap(),
            vec![peer.clone()],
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
                vec![peer.clone()],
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
            LocalStreamSpec::tcp("api", "127.0.0.1:18080".parse().unwrap(), vec![peer.clone()]),
            LocalStreamSpec::tcp("api", "127.0.0.1:18081".parse().unwrap(), vec![peer.clone()]),
        ]);
        assert!(dup.to_stream_service_specs(&dg, false).is_err());

        // Exceeding MAX_PERSISTENT_STREAMS_PER_PEN (16) rejected.
        let too_many: Vec<LocalStreamSpec> = (0..=MAX_PERSISTENT_STREAMS_PER_PEN)
            .map(|i| {
                LocalStreamSpec::tcp(
                    format!("svc-{i:02}"),
                    format!("127.0.0.1:{}", 18100 + i).parse().unwrap(),
                    vec![peer.clone()],
                )
            })
            .collect();
        let over = LocalStreamsFile::new(too_many);
        assert!(over.to_stream_service_specs(&dg, false).is_err());

        // upstream_response_header_timeout_secs bounds: 0 and 601 rejected, 1 and 600 accepted,
        // and omitted field defaults to 30.
        let omitted_timeout = format!(
            r#"{{"version":1,"streams":[{{"service":"ollama","target_tcp":"127.0.0.1:11434","allowed_peers":["{peer}"]}}]}}"#
        );
        let parsed_default: LocalStreamsFile = serde_json::from_str(&omitted_timeout).unwrap();
        assert_eq!(
            parsed_default.streams[0].upstream_response_header_timeout_secs,
            30
        );
        assert!(parsed_default.to_stream_service_specs(&dg, false).is_ok());

        for bad_timeout in [0u64, 601, u64::MAX] {
            let mut bad = LocalStreamSpec::tcp(
                "ollama",
                "127.0.0.1:11434".parse().unwrap(),
                vec![peer.clone()],
            );
            bad.upstream_response_header_timeout_secs = bad_timeout;
            assert!(
                bad.to_stream_service_spec(&dg, false).is_err(),
                "timeout {bad_timeout} must fail validation"
            );
        }
        for ok_timeout in [1u64, 30, 300, 600] {
            let mut ok = LocalStreamSpec::tcp(
                "ollama",
                "127.0.0.1:11434".parse().unwrap(),
                vec![peer.clone()],
            );
            ok.upstream_response_header_timeout_secs = ok_timeout;
            let runtime = ok.to_stream_service_spec(&dg, false).unwrap();
            assert_eq!(runtime.upstream_response_header_timeout_secs, ok_timeout);
        }

        // Lexical-only sidecar validation allows container UDS paths that don't exist on host
        // while rejecting target_tcp, relative/abstract paths, and invalid timeouts.
        let sidecar_ok = LocalStreamsFile::new(vec![LocalStreamSpec::unix(
            "ollama",
            "/run/hogman-in/nonexistent-container-worker.sock",
            vec![peer.clone()],
        )]);
        sidecar_ok
            .validate_lexical_for_sidecar_publish()
            .expect("lexical sealed-sidecar validation must not require container dir on host");

        let sidecar_tcp = LocalStreamsFile::new(vec![LocalStreamSpec::tcp(
            "ollama",
            "127.0.0.1:11434".parse().unwrap(),
            vec![peer.clone()],
        )]);
        assert!(sidecar_tcp.validate_lexical_for_sidecar_publish().is_err());

        let sidecar_rel = LocalStreamsFile::new(vec![LocalStreamSpec::unix(
            "ollama",
            "relative/worker.sock",
            vec![peer],
        )]);
        assert!(sidecar_rel.validate_lexical_for_sidecar_publish().is_err());
    }
}
