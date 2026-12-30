//! Hogman V2 host daemon (`hogman-hostd`) and zero-internet 3-container sealed sidecar.
//!
//! Core modules:
//! - [`config`]: Strictly local-only share, upstream target, and runtime limit config.
//! - [`ssrf`]: V1-parity SSRF, post-DNS rebinding dial guard, and unconditional
//!   `X-Hogman-*` / `X_Hogman_*` ingress header stripping + opt-in identity injection.
//! - [`acl`]: Pre-ACL per-`(peer, scope)` cancellation controller, `AuthorityState`
//!   wrapper, signed `RevocationAck` receipts, and local-first revocation ingestion
//!   (persistent registry watch stream, direct Owner->`hostd` LAN/QUIC push, peer gossip).
//! - [`http_proxy`]: Single-SAN TLS (`rustls` + `aws-lc-rs`), RFC 9113 strict Triple-Lock
//!   (`stream_target == SNI == Host == :authority`), Pre-PSL `Set-Cookie` wider-domain
//!   guard, `Origin-Agent-Cluster: ?1`, HSTS sanitization, and live-kick `wss://` proxy.
//! - [`folder`]: `cap-std 4.0.3` confined static folder server with `noDotfiles`,
//!   Unix `O_NONBLOCK | O_NOFOLLOW` + `file_type().is_file()` FIFO defense,
//!   mandatory `Content-Disposition: attachment` + sandbox CSP, and single-range `Range:`.
//! - [`game_host`]: Direct-Only `ALPN_GAME` server barrier (`enforce_server_direct_only`
//!   post-`incoming.await` + `watch_direct_only`) and TCP / 6-byte framed UDP bridge.
//! - [`sidecar`]: 3-container sealed sidecar Unix socket security (`O_NOFOLLOW`,
//!   `SO_PEERCRED`), zero-internet `bridge` mode, and CA bundle freshness loader.

#![forbid(unsafe_code)]

pub mod acl;
pub mod acme_worker;
pub mod cli;
pub mod config;
pub mod folder;
pub mod game_host;
pub mod http_proxy;
pub mod sidecar;
pub mod ssrf;
pub mod stream_host;
mod stream_host_http;

pub use cli::{run_cli, run_cli_from};

use std::collections::HashSet;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use hogman_dag::{
    ALPN_GAME, ALPN_STREAM, ALPN_WEB, AuthorityState, ED25519_SIG_LEN, Ed25519PublicKey,
    Ed25519SecretKey, GroupId, PenSlugBinding, PenSlugBindingStatus, SigAlg,
    SignupAdmissionVoucher, validate_pen_slug,
};
use hogman_net::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
use hogman_net::transport::{IrohPeerConnection, PeerConnection, PeerEndpointAddr, PenTransport};
use thiserror::Error;
use tokio::sync::{Mutex, Semaphore, watch};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use zeroize::Zeroize;

use crate::acl::{
    ALPN_REVOCATION_PUSH, AclController, DEFAULT_LOG_PUSH_READ_TIMEOUT, ExternalEntriesHook,
    HOSTD_CLOSE_CODE_REVOKED, MAX_CONCURRENT_REVOCATION_PUSHES, PeerIdentityMap,
    handle_direct_log_push_stream, spawn_registry_watch_loop,
};
use crate::acme_worker::{
    AcmeWorkerParams, PenAdmissionState, new_pen_admission_slot, spawn_acme_worker,
    spawn_cached_cert_watcher,
};
use crate::config::{
    HostdConfig, LocalStreamsFile, PidFileGuard, ShareConfig, TargetValidationPolicy,
    UpstreamTarget, enforce_inline_share_policy, write_pid_file_with_mode,
};
use crate::game_host::{GameHostRegistry, GameHostServer, GameListenerSpec, GameReconcileOutcome};
use crate::http_proxy::{
    CancellableIrohBiStream, DEFAULT_MAX_H2_CONCURRENT_STREAMS, HttpProxyConfig, HttpProxyServer,
    ShareCertResolver,
};
use crate::sidecar::{CaBundleReport, load_ca_bundle};
use crate::ssrf::{DialGuard, is_configured_loopback_host};
use crate::stream_host::{
    StreamHostRegistry, StreamHostServer, StreamReconcileOutcome, StreamServiceSpec, StreamTarget,
};

/// Computes the exact deterministic ALPN union for a pen endpoint:
/// - `{ALPN_WEB}` iff `has_web_or_folder_shares`
/// - `{ALPN_GAME}` iff `has_game_listeners`
/// - `{ALPN_STREAM}` iff `has_stream_listeners`
/// - `{ALPN_REVOCATION_PUSH}` iff any of the three is `true`
///
/// Decoupling `ALPN_WEB` from `ALPN_GAME` ensures UDP/TCP+UDP-only hosts advertise ONLY
/// `{ALPN_GAME, ALPN_REVOCATION_PUSH}` with zero `ALPN_WEB` and zero ACME issuance.
pub fn compute_endpoint_alpns(
    has_web_or_folder_shares: bool,
    has_game_listeners: bool,
    has_stream_listeners: bool,
) -> Vec<Vec<u8>> {
    let mut alpns = Vec::with_capacity(4);
    if has_web_or_folder_shares {
        alpns.push(ALPN_WEB.to_vec());
    }
    if has_game_listeners {
        alpns.push(ALPN_GAME.to_vec());
    }
    if has_stream_listeners {
        alpns.push(ALPN_STREAM.to_vec());
    }
    if has_web_or_folder_shares || has_game_listeners || has_stream_listeners {
        alpns.push(ALPN_REVOCATION_PUSH.to_vec());
    }
    alpns
}

/// Recomputes and applies the exact deterministic ALPN union onto `endpoint`.
pub fn recompute_endpoint_alpns(
    endpoint: &ManagedPenEndpoint,
    has_web_or_folder_shares: bool,
    has_game_listeners: bool,
    has_stream_listeners: bool,
) -> Result<Vec<Vec<u8>>> {
    let alpns = compute_endpoint_alpns(
        has_web_or_folder_shares,
        has_game_listeners,
        has_stream_listeners,
    );
    endpoint.set_alpns(alpns.clone())?;
    Ok(alpns)
}

fn share_injects_identity_headers(share: &ShareConfig) -> bool {
    match &share.target {
        UpstreamTarget::Http { url } | UpstreamTarget::Https { url, .. } => url
            .host_str()
            .is_some_and(is_configured_loopback_host),
        UpstreamTarget::UnixSocket { .. } => true,
        UpstreamTarget::StaticFolder { .. } => false,
    }
}

/// Crate semantic version.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default global cap on concurrent inbound QUIC connections accepted by [`HostdServer`].
pub const DEFAULT_MAX_INBOUND_CONNECTIONS: usize = 512;

/// Production Hogman V2 dedicated pen apex domain (`p.hogpen.network`).
pub use hogman_dag::DEFAULT_PEN_APEX;

/// Top-level error type for `hogman-hostd`.
#[derive(Debug, Error)]
pub enum HostdError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("SSRF / egress policy violation: {0}")]
    Ssrf(String),

    #[error("access forbidden: {0}")]
    Forbidden(String),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("upstream error: {0}")]
    Upstream(String),

    #[error("sidecar / Unix socket error: {0}")]
    Sidecar(String),

    #[error("ACME error: {0}")]
    Acme(#[from] hogman_acme::AcmeError),

    #[error("transport error: {0}")]
    Net(#[from] hogman_net::NetError),

    #[error("authority error: {0}")]
    Dag(#[from] hogman_dag::DagError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<hogman_net::TargetValidationError> for HostdError {
    fn from(err: hogman_net::TargetValidationError) -> Self {
        match err {
            hogman_net::TargetValidationError::Config(msg) => Self::Config(msg),
            hogman_net::TargetValidationError::Ssrf(msg) => Self::Ssrf(msg),
        }
    }
}

pub type Result<T> = std::result::Result<T, HostdError>;

/// Narrow dependency injection options for [`HostdServer::start_embedded`].
///
/// Deliberately excludes daemon stores and OS keychain handles: embedded hosting only
/// receives the shared pen [`ManagedPenEndpoint`], live [`DialGuard`], optional bounded
/// inbound Tokio runtime handle, concurrency caps, and an optional callback for forwarding
/// externally ingested Layer-0 entries back to the daemon's single writer.
pub struct EmbeddedHostdOptions {
    pub endpoint: Arc<ManagedPenEndpoint>,
    pub dial_guard: DialGuard,
    pub inbound_runtime: Option<tokio::runtime::Handle>,
    pub max_inbound_connections: usize,
    pub max_h2_concurrent_streams: u32,
    pub on_external_authority_entries: Option<ExternalEntriesHook>,
    /// Optional in-memory `ZeroizeOnDrop` host secret key for embedded daemon hosting so
    /// no plaintext `hostd.key` file or hex string copy is ever needed. When set,
    /// `config.host_secret_key_hex` must be empty and `config.host_secret_key_file` must be `None`.
    pub host_secret_key: Option<Ed25519SecretKey>,
    /// Optional caller-owned [`StreamHostRegistry`] shared with the unified daemon's
    /// `ipc.sock` tunnel manager so TCP `ALPN_STREAM` listeners can be registered before or
    /// after `HostdServer::start_embedded`. When `None`, a fresh empty registry is created.
    pub stream_registry: Option<Arc<StreamHostRegistry>>,
    /// Optional caller-owned [`GameHostRegistry`] shared with the unified daemon's
    /// `ipc.sock` tunnel manager so UDP / TCP+UDP `ALPN_GAME` listeners can be registered
    /// before or after `HostdServer::start_embedded`. When `None`, a fresh empty registry is created.
    pub game_registry: Option<Arc<GameHostRegistry>>,
    /// When `true`, an external daemon-owned inbound router (`PenInboundRouter`) owns
    /// `endpoint.endpoint().accept()` and `endpoint.set_alpns(...)`. `HostdServer` publishes
    /// its desired hosting ALPNs via [`HostdServer::subscribe_hosting_alpns`] and runs only
    /// its control/ACME/revocation loop without racing `accept()` or wiping non-hosting ALPNs
    /// such as `ALPN_SEND`.
    ///
    /// Defaults to `false` so standalone `HostdServer` and existing embedded callers keep
    /// their self-contained accept loop unchanged.
    pub external_inbound_router: bool,
    /// Optional initial GMK-free read-only [`PeerIdentityMap`] pushed by the unified
    /// `hogman daemon` when the pen's verified `DirectorySnapshot` has Phase-B format active.
    /// `None` (default) leaves `peer_identities` empty so `X-Hogman-Handle` and
    /// `X-Hogman-Member-Id` are omitted fail-closed.
    pub initial_peer_identities: Option<PeerIdentityMap>,
}

impl EmbeddedHostdOptions {
    /// Creates embedded hosting options for `endpoint` using safe default resource caps
    /// ([`DEFAULT_MAX_INBOUND_CONNECTIONS`], [`DEFAULT_MAX_H2_CONCURRENT_STREAMS`]), an
    /// empty [`DialGuard`], and the current Tokio runtime.
    pub fn new(endpoint: Arc<ManagedPenEndpoint>) -> Self {
        Self {
            endpoint,
            dial_guard: DialGuard::default(),
            inbound_runtime: None,
            max_inbound_connections: DEFAULT_MAX_INBOUND_CONNECTIONS,
            max_h2_concurrent_streams: DEFAULT_MAX_H2_CONCURRENT_STREAMS,
            on_external_authority_entries: None,
            host_secret_key: None,
            stream_registry: None,
            game_registry: None,
            external_inbound_router: false,
            initial_peer_identities: None,
        }
    }
}

impl fmt::Debug for EmbeddedHostdOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmbeddedHostdOptions")
            .field("pen_id", &hex::encode(self.endpoint.pen_id()))
            .field("peer_id", &hex::encode(self.endpoint.local_peer_id()))
            .field("dial_guard", &self.dial_guard)
            .field("has_inbound_runtime", &self.inbound_runtime.is_some())
            .field("max_inbound_connections", &self.max_inbound_connections)
            .field("max_h2_concurrent_streams", &self.max_h2_concurrent_streams)
            .field(
                "has_on_external_authority_entries",
                &self.on_external_authority_entries.is_some(),
            )
            .field("has_host_secret_key", &self.host_secret_key.is_some())
            .field("has_stream_registry", &self.stream_registry.is_some())
            .field("has_game_registry", &self.game_registry.is_some())
            .field("external_inbound_router", &self.external_inbound_router)
            .field(
                "initial_peer_identities_len",
                &self.initial_peer_identities.as_ref().map(std::collections::HashMap::len),
            )
            .finish()
    }
}

/// Pre-built per-ALPN `iroh::endpoint::ServerConfig`s and dynamic stream multi-ALPN
/// fallback configs for PQ-safe flow-control enforcement (`Sec P0-1`, `#5962`, `#5974`).
struct PerAlpnServerConfigs {
    web: Arc<iroh::endpoint::ServerConfig>,
    game: Arc<iroh::endpoint::ServerConfig>,
    stream_direct: Arc<iroh::endpoint::ServerConfig>,
    stream_relayed: Arc<iroh::endpoint::ServerConfig>,
    revocation_push: Arc<iroh::endpoint::ServerConfig>,
    fallback_stream_direct: std::sync::RwLock<(Vec<Vec<u8>>, Arc<iroh::endpoint::ServerConfig>)>,
    fallback_relay_clamped: std::sync::RwLock<(Vec<Vec<u8>>, Arc<iroh::endpoint::ServerConfig>)>,
}

impl PerAlpnServerConfigs {
    fn build(endpoint: &ManagedPenEndpoint, initial_alpns: &[Vec<u8>]) -> Self {
        let ep = endpoint.endpoint();
        let build_single = |alpn: &[u8], transport: iroh::endpoint::QuicTransportConfig| {
            Arc::new(
                ep.create_server_config_builder(vec![alpn.to_vec()])
                    .set_transport_config(transport)
                    .build(),
            )
        };
        let web = build_single(ALPN_WEB, hogman_net::stream::server_web_transport_config());
        let game = build_single(
            ALPN_GAME,
            hogman_net::stream::server_clamped_control_transport_config(),
        );
        let stream_direct = build_single(
            ALPN_STREAM,
            hogman_net::stream::server_stream_direct_transport_config(),
        );
        let stream_relayed = build_single(
            ALPN_STREAM,
            hogman_net::stream::server_stream_relayed_transport_config(),
        );
        let revocation_push = build_single(
            ALPN_REVOCATION_PUSH,
            hogman_net::stream::server_clamped_control_transport_config(),
        );
        let fallback_direct_cfg = Self::build_stream_direct_fallback(endpoint, initial_alpns);
        let fallback_relay_cfg = Self::build_relay_clamped_fallback(endpoint, initial_alpns);
        Self {
            web,
            game,
            stream_direct,
            stream_relayed,
            revocation_push,
            fallback_stream_direct: std::sync::RwLock::new((
                initial_alpns.to_vec(),
                fallback_direct_cfg,
            )),
            fallback_relay_clamped: std::sync::RwLock::new((
                initial_alpns.to_vec(),
                fallback_relay_cfg,
            )),
        }
    }

    fn build_stream_direct_fallback(
        endpoint: &ManagedPenEndpoint,
        alpns: &[Vec<u8>],
    ) -> Arc<iroh::endpoint::ServerConfig> {
        Arc::new(
            endpoint
                .endpoint()
                .create_server_config_builder(alpns.to_vec())
                .set_transport_config(
                    hogman_net::stream::endpoint_stream_direct_fallback_transport_config(),
                )
                .build(),
        )
    }

    fn build_relay_clamped_fallback(
        endpoint: &ManagedPenEndpoint,
        alpns: &[Vec<u8>],
    ) -> Arc<iroh::endpoint::ServerConfig> {
        Arc::new(
            endpoint
                .endpoint()
                .create_server_config_builder(alpns.to_vec())
                .set_transport_config(
                    hogman_net::stream::endpoint_relay_clamped_fallback_transport_config(),
                )
                .build(),
        )
    }

    fn refresh_fallbacks(&self, endpoint: &ManagedPenEndpoint, alpns: &[Vec<u8>]) {
        let needs_direct = self
            .fallback_stream_direct
            .read()
            .map(|g| g.0 != alpns)
            .unwrap_or(true);
        if needs_direct {
            let next = Self::build_stream_direct_fallback(endpoint, alpns);
            if let Ok(mut guard) = self.fallback_stream_direct.write() {
                *guard = (alpns.to_vec(), next);
            }
        }
        let needs_relay = self
            .fallback_relay_clamped
            .read()
            .map(|g| g.0 != alpns)
            .unwrap_or(true);
        if needs_relay {
            let next = Self::build_relay_clamped_fallback(endpoint, alpns);
            if let Ok(mut guard) = self.fallback_relay_clamped.write() {
                *guard = (alpns.to_vec(), next);
            }
        }
    }

    fn stream_direct_fallback_for(
        &self,
        endpoint: &ManagedPenEndpoint,
        alpns: &[Vec<u8>],
    ) -> Arc<iroh::endpoint::ServerConfig> {
        if let Ok(guard) = self.fallback_stream_direct.read()
            && guard.0 == alpns
        {
            return Arc::clone(&guard.1);
        }
        let next = Self::build_stream_direct_fallback(endpoint, alpns);
        if let Ok(mut guard) = self.fallback_stream_direct.write() {
            *guard = (alpns.to_vec(), Arc::clone(&next));
        }
        next
    }

    fn relay_clamped_fallback_for(
        &self,
        endpoint: &ManagedPenEndpoint,
        alpns: &[Vec<u8>],
    ) -> Arc<iroh::endpoint::ServerConfig> {
        if let Ok(guard) = self.fallback_relay_clamped.read()
            && guard.0 == alpns
        {
            return Arc::clone(&guard.1);
        }
        let next = Self::build_relay_clamped_fallback(endpoint, alpns);
        if let Ok(mut guard) = self.fallback_relay_clamped.write() {
            *guard = (alpns.to_vec(), Arc::clone(&next));
        }
        next
    }
}

/// Top-level Hogman V2 host daemon wiring `hogman-dag`, `hogman-net`, `hogman-acme`,
/// Triple-Lock HTTPS/folder proxy, Direct-Only `ALPN_GAME` host, local-first revocation,
/// and live `SIGHUP` share reloading (or embedded daemon hosting via [`HostdServer::start_embedded`]).
pub struct HostdServer {
    config: HostdConfig,
    embedded: bool,
    external_inbound_router: bool,
    host_secret_key_for_acme: Ed25519SecretKey,
    endpoint: Arc<ManagedPenEndpoint>,
    server_configs: PerAlpnServerConfigs,
    hosting_alpns_tx: watch::Sender<Vec<Vec<u8>>>,
    acl: Arc<AclController>,
    http_proxy: Arc<HttpProxyServer>,
    game_host: Arc<GameHostServer>,
    stream_registry: Arc<StreamHostRegistry>,
    stream_host: Arc<StreamHostServer>,
    dial_guard: DialGuard,
    inbound_runtime: Option<tokio::runtime::Handle>,
    inbound_conn_sem: Arc<Semaphore>,
    max_inbound_connections: usize,
    ca_report: CaBundleReport,
    revocation_push_sem: Arc<Semaphore>,
    shares_tx: watch::Sender<Vec<ShareConfig>>,
    pen_admission: Arc<ArcSwap<PenAdmissionState>>,
    reload_lock: Mutex<()>,
    share_commit_lock: std::sync::Mutex<()>,
    #[cfg(unix)]
    sighup: Mutex<Option<tokio::signal::unix::Signal>>,
    pid_file_guard: std::sync::Mutex<Option<PidFileGuard>>,
}

impl fmt::Debug for HostdServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostdServer")
            .field("config", &self.config)
            .field("embedded", &self.embedded)
            .field("max_inbound_connections", &self.max_inbound_connections)
            .field("acl", &self.acl)
            .field("http_proxy", &self.http_proxy)
            .field("game_host", &self.game_host)
            .field("stream_host", &self.stream_host)
            .finish()
    }
}

impl HostdServer {
    /// Initializes a standalone [`HostdServer`] from local [`HostdConfig`], an initial verified
    /// Layer-0 [`AuthorityState`], and a [`ShareCertResolver`] (populated from
    /// `hogman-acme::CertManager` or local single-SAN certs).
    /// Starts `HostdServer` (binding its dedicated `ManagedPenEndpoint`).
    pub async fn start(
        config: HostdConfig,
        authority_state: AuthorityState,
        cert_resolver: Arc<ShareCertResolver>,
    ) -> Result<Arc<Self>> {
        Self::start_with_pid_guard(config, authority_state, cert_resolver, None).await
    }

    /// Starts `HostdServer`, adopting an already-held `preacquired_pid_guard` if provided
    /// (used by `hogman hostd serve` to hold `hostd.pid.lock` before probing sibling
    /// `daemon.lock` and before binding `ManagedPenEndpoint`, eliminating the check-then-act
    /// mutual-exclusion race window).
    pub async fn start_with_pid_guard(
        mut config: HostdConfig,
        authority_state: AuthorityState,
        cert_resolver: Arc<ShareCertResolver>,
        preacquired_pid_guard: Option<PidFileGuard>,
    ) -> Result<Arc<Self>> {
        hogman_net::ensure_crypto_provider();
        config.validate()?;

        if authority_state.group_id() != config.group_id {
            return Err(HostdError::Config(format!(
                "authority_state group_id {} does not match hostd config group_id {}",
                authority_state.group_id().to_hex(),
                config.group_id.to_hex()
            )));
        }
        let (expected_genesis_hash, expected_pk_owner) = config.pinned_genesis()?;
        authority_state.verify_genesis_and_epoch_pin(
            &expected_genesis_hash,
            &expected_pk_owner,
            config.min_owner_epoch,
        )?;
        let initial_pen_slug_binding = resolve_pen_slug_binding_for_state(
            &authority_state,
            config.group_id,
            config.pen_slug_binding.as_ref(),
        )?;
        let pen_admission =
            new_pen_admission_slot(initial_pen_slug_binding, config.admission_voucher.clone());

        let mut secret_bytes = config.secret_key_bytes()?;
        let host_sk = Ed25519SecretKey::from_bytes(secret_bytes);
        let host_secret_key_for_acme = Ed25519SecretKey::from_bytes(secret_bytes);
        config.scrub_secret_key();
        let host_pubkey = host_sk.public_key();
        if !authority_state.is_host_active(&host_pubkey) {
            secret_bytes.zeroize();
            return Err(HostdError::Forbidden(
                "device is not an active server (`is_host=false` or revoked); enroll with `hogman knock --server` to run hogman-hostd"
                    .to_owned(),
            ));
        }

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let ca_report = match load_ca_bundle(&config.ca_bundle, None, now_unix) {
            Ok(report) => report,
            Err(err) => {
                secret_bytes.zeroize();
                return Err(err);
            }
        };

        let mut ep_cfg = PenEndpointConfig::new(
            *config.group_id.as_bytes(),
            secret_bytes,
            config.allowed_relay_urls.clone(),
        );
        secret_bytes.zeroize();
        ep_cfg.allow_relay_disabled = config.allow_relay_disabled;
        ep_cfg.allow_insecure_http = config.allow_insecure_http;
        ep_cfg.bind_addrs = config.bind_addrs.clone();
        ep_cfg.alpns = Vec::new();
        ep_cfg.ca_mode = ca_report.to_net_ca_root_mode(config.sealed_sidecar);

        let pid_file_guard = match preacquired_pid_guard {
            Some(guard) => {
                guard.write_runtime_mode(config.sealed_sidecar)?;
                Some(guard)
            }
            None => match config.effective_pid_file() {
                Some(pid_path) => Some(write_pid_file_with_mode(&pid_path, config.sealed_sidecar)?),
                None => None,
            },
        };

        let endpoint = ManagedPenEndpoint::bind(ep_cfg).await?;
        let dial_guard = DialGuard::new();
        for addr in endpoint
            .bound_sockets()
            .into_iter()
            .chain(config.bind_addrs.iter().copied())
            .chain(endpoint.local_addr().direct_addrs)
        {
            dial_guard.add_forbidden_port(addr.port());
        }

        let acl = AclController::with_pin_and_persistence(
            authority_state,
            host_pubkey,
            Some(host_sk),
            expected_genesis_hash,
            expected_pk_owner,
            config.min_owner_epoch,
            config.authority_log_path.clone(),
        )?;
        acl.attach_cert_resolver(Arc::clone(&cert_resolver));

        let proxy_cfg = HttpProxyConfig {
            upstream_policy: config.upstream_policy,
            max_streams_per_peer: config.max_streams_per_peer,
            max_requests_per_share: config.max_requests_per_share,
            max_h2_concurrent_streams: DEFAULT_MAX_H2_CONCURRENT_STREAMS,
            tls_handshake_timeout: config.tls_handshake_timeout(),
            http_header_timeout: config.http_header_timeout(),
            upstream_dial_timeout: crate::ssrf::DEFAULT_UPSTREAM_DIAL_TIMEOUT,
            dial_guard: dial_guard.clone(),
        };
        let http_proxy = HttpProxyServer::new(
            Arc::clone(&acl),
            cert_resolver,
            proxy_cfg,
            ca_report.to_root_cert_store(),
        )?;
        let game_registry = GameHostRegistry::new();
        let game_host = GameHostServer::new_with_registry(
            Arc::clone(&acl),
            Arc::clone(&game_registry),
            config.upstream_policy,
            dial_guard.clone(),
        );
        let stream_registry = StreamHostRegistry::new();
        let stream_host = StreamHostServer::new(
            Arc::clone(&acl),
            Arc::clone(&stream_registry),
            dial_guard.clone(),
        );

        let target_policy = build_hostd_target_policy(&endpoint, &config, &dial_guard);
        let effective_shares = config.resolve_effective_shares(&target_policy)?;
        let prepared_http =
            http_proxy.prepare_shares_with_policy(&effective_shares, &target_policy)?;
        let _ = http_proxy.commit_prepared_shares(prepared_http);

        let initial_share_configs: Vec<ShareConfig> =
            effective_shares.into_iter().map(|(s, _)| s).collect();
        if initial_share_configs.iter().any(share_injects_identity_headers) {
            info!(
                mode = if config.sealed_sidecar {
                    "sealed"
                } else {
                    "standalone"
                },
                "standalone/sealed hogman-hostd is GMK-free: loopback/Unix web shares emit X-Hogman-Peer-Id, X-Hogman-Scope, and X-Hogman-Share only; X-Hogman-Handle and X-Hogman-Member-Id require unified hogman daemon"
            );
        }
        let has_initial_shares = !initial_share_configs.is_empty();
        let (shares_tx, _) = watch::channel(initial_share_configs);

        if let Some(ref streams_path) = config.streams_file
            && let Some(local_streams) = LocalStreamsFile::load_from_file_optional(streams_path)?
        {
            let fallback_pen_slug = pen_admission
                .load()
                .pen_slug_binding
                .as_ref()
                .map(|b| b.pen_slug.clone());
            let (tcp_specs, game_specs) = local_streams.to_listener_specs(
                fallback_pen_slug.as_deref(),
                &config.pen_apex,
                config.upstream_policy,
                &dial_guard,
                config.sealed_sidecar,
            )?;
            let _ = stream_registry.reconcile_persistent(tcp_specs, &dial_guard)?;
            let _ = game_host.reconcile_persistent(game_specs)?;
        }

        let initial_alpns = recompute_endpoint_alpns(
            &endpoint,
            has_initial_shares,
            !game_host.is_empty(),
            !stream_registry.is_empty(),
        )?;
        let server_configs = PerAlpnServerConfigs::build(&endpoint, &initial_alpns);
        let (hosting_alpns_tx, _) = watch::channel(initial_alpns);

        #[cfg(unix)]
        let sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;

        Ok(Arc::new(Self {
            config,
            embedded: false,
            external_inbound_router: false,
            host_secret_key_for_acme,
            endpoint,
            server_configs,
            hosting_alpns_tx,
            acl,
            http_proxy,
            game_host,
            stream_registry,
            stream_host,
            dial_guard,
            inbound_runtime: None,
            inbound_conn_sem: Arc::new(Semaphore::new(DEFAULT_MAX_INBOUND_CONNECTIONS)),
            max_inbound_connections: DEFAULT_MAX_INBOUND_CONNECTIONS,
            ca_report,
            revocation_push_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_REVOCATION_PUSHES)),
            shares_tx,
            pen_admission,
            reload_lock: Mutex::new(()),
            share_commit_lock: std::sync::Mutex::new(()),
            #[cfg(unix)]
            sighup: Mutex::new(Some(sighup)),
            pid_file_guard: std::sync::Mutex::new(pid_file_guard),
        }))
    }

    /// Initializes an embedded [`HostdServer`] sharing an existing [`ManagedPenEndpoint`]
    /// owned by the unified `hogman daemon`.
    ///
    /// Security and isolation invariants:
    /// - Enforces identical fail-closed config, Genesis/epoch pin, and active-host checks
    ///   as [`Self::start`].
    /// - Verifies `opts.endpoint` matches both `config.group_id` and `host_pubkey`.
    /// - Leaves `authority_log_path = None` on [`AclController`] so the daemon remains the
    ///   sole durable writer for `logs/<gid>.json`, optionally forwarding externally
    ///   ingested gossip/push entries via `opts.on_external_authority_entries`.
    /// - Wires `opts.dial_guard` (live `forbidden_self_ports` + `forbidden_unix_prefixes`),
    ///   `opts.max_inbound_connections`, `opts.max_h2_concurrent_streams`, and optional
    ///   dedicated bounded `opts.inbound_runtime`.
    /// - Skips `SIGHUP`, `pid_file`, and `registry_watch`, and activates inbound ALPNs
    ///   (`[ALPN_WEB, ALPN_GAME, ALPN_REVOCATION_PUSH]`) on the shared endpoint only after
    ///   all validation and share preparation succeed.
    pub async fn start_embedded(
        mut config: HostdConfig,
        authority_state: AuthorityState,
        cert_resolver: Arc<ShareCertResolver>,
        opts: EmbeddedHostdOptions,
    ) -> Result<Arc<Self>> {
        hogman_net::ensure_crypto_provider();
        let (host_sk, host_secret_key_for_acme) = match opts.host_secret_key {
            Some(sk) => {
                if !config.host_secret_key_hex.trim().is_empty()
                    || config.host_secret_key_file.is_some()
                {
                    return Err(HostdError::Config(
                        "configure either EmbeddedHostdOptions::host_secret_key or config host secret key, not both"
                            .to_owned(),
                    ));
                }
                config.validate_without_secret_key()?;
                let acme_copy = Ed25519SecretKey::from_bytes(*sk.as_bytes());
                (sk, acme_copy)
            }
            None => {
                config.validate()?;
                let mut secret_bytes = config.secret_key_bytes()?;
                let sk = Ed25519SecretKey::from_bytes(secret_bytes);
                let acme_copy = Ed25519SecretKey::from_bytes(secret_bytes);
                secret_bytes.zeroize();
                (sk, acme_copy)
            }
        };
        config.scrub_secret_key();

        if opts.max_inbound_connections == 0 {
            return Err(HostdError::Config(
                "embedded max_inbound_connections must be >= 1".to_owned(),
            ));
        }
        if opts.max_h2_concurrent_streams == 0 {
            return Err(HostdError::Config(
                "embedded max_h2_concurrent_streams must be >= 1".to_owned(),
            ));
        }

        if authority_state.group_id() != config.group_id {
            return Err(HostdError::Config(format!(
                "authority_state group_id {} does not match hostd config group_id {}",
                authority_state.group_id().to_hex(),
                config.group_id.to_hex()
            )));
        }
        let (expected_genesis_hash, expected_pk_owner) = config.pinned_genesis()?;
        authority_state.verify_genesis_and_epoch_pin(
            &expected_genesis_hash,
            &expected_pk_owner,
            config.min_owner_epoch,
        )?;
        let initial_pen_slug_binding = resolve_pen_slug_binding_for_state(
            &authority_state,
            config.group_id,
            config.pen_slug_binding.as_ref(),
        )?;
        let pen_admission =
            new_pen_admission_slot(initial_pen_slug_binding, config.admission_voucher.clone());

        let host_pubkey = host_sk.public_key();
        if !authority_state.is_host_active(&host_pubkey) {
            return Err(HostdError::Forbidden(
                "device is not an active server (`is_host=false` or revoked); enroll with `hogman knock --server` to run embedded hosting"
                    .to_owned(),
            ));
        }

        if opts.endpoint.pen_id() != *config.group_id.as_bytes() {
            return Err(HostdError::Config(format!(
                "embedded endpoint pen_id {} does not match hostd config group_id {}",
                hex::encode(opts.endpoint.pen_id()),
                config.group_id.to_hex()
            )));
        }
        if opts.endpoint.local_peer_id() != *host_pubkey.as_bytes() {
            return Err(HostdError::Config(format!(
                "embedded endpoint local_peer_id {} does not match host_pubkey {}",
                hex::encode(opts.endpoint.local_peer_id()),
                hex::encode(host_pubkey.as_bytes())
            )));
        }

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let ca_report = load_ca_bundle(&config.ca_bundle, None, now_unix)?;

        // Embedded daemon owns durable Layer-0 log persistence -> authority_log_path = None.
        let acl = AclController::with_pin_and_persistence(
            authority_state,
            host_pubkey,
            Some(host_sk),
            expected_genesis_hash,
            expected_pk_owner,
            config.min_owner_epoch,
            None,
        )?;
        acl.attach_cert_resolver(Arc::clone(&cert_resolver));
        acl.set_on_external_entries_hook(opts.on_external_authority_entries);
        if let Some(identities) = opts.initial_peer_identities {
            acl.update_peer_identities(identities).await;
        }

        let proxy_cfg = HttpProxyConfig {
            upstream_policy: config.upstream_policy,
            max_streams_per_peer: config.max_streams_per_peer,
            max_requests_per_share: config.max_requests_per_share,
            max_h2_concurrent_streams: opts.max_h2_concurrent_streams,
            tls_handshake_timeout: config.tls_handshake_timeout(),
            http_header_timeout: config.http_header_timeout(),
            upstream_dial_timeout: crate::ssrf::DEFAULT_UPSTREAM_DIAL_TIMEOUT,
            dial_guard: opts.dial_guard.clone(),
        };
        let http_proxy = HttpProxyServer::new(
            Arc::clone(&acl),
            cert_resolver,
            proxy_cfg,
            ca_report.to_root_cert_store(),
        )?;
        let game_registry = opts.game_registry.unwrap_or_default();
        let game_host = GameHostServer::new_with_registry(
            Arc::clone(&acl),
            game_registry,
            config.upstream_policy,
            opts.dial_guard.clone(),
        );
        let stream_registry = opts.stream_registry.unwrap_or_default();
        let stream_host = StreamHostServer::new(
            Arc::clone(&acl),
            Arc::clone(&stream_registry),
            opts.dial_guard.clone(),
        );

        let target_policy = build_hostd_target_policy(&opts.endpoint, &config, &opts.dial_guard);
        let effective_shares = config.resolve_effective_shares(&target_policy)?;
        let prepared_http =
            http_proxy.prepare_shares_with_policy(&effective_shares, &target_policy)?;
        let _ = http_proxy.commit_prepared_shares(prepared_http);

        let initial_share_configs: Vec<ShareConfig> =
            effective_shares.into_iter().map(|(s, _)| s).collect();
        let has_initial_shares = !initial_share_configs.is_empty();
        let (shares_tx, _) = watch::channel(initial_share_configs);

        // Enable exact deterministic inbound hosting ALPNs on the shared endpoint only after
        // all validation and share preparation have succeeded cleanly (or publish them to the
        // external daemon-owned `PenInboundRouter` without overwriting non-hosting ALPNs).
        let initial_alpns = compute_endpoint_alpns(
            has_initial_shares,
            !game_host.is_empty(),
            !stream_registry.is_empty(),
        );
        if !opts.external_inbound_router {
            opts.endpoint.set_alpns(initial_alpns.clone())?;
        }
        let server_configs = PerAlpnServerConfigs::build(&opts.endpoint, &initial_alpns);
        let (hosting_alpns_tx, _) = watch::channel(initial_alpns);

        Ok(Arc::new(Self {
            config,
            embedded: true,
            external_inbound_router: opts.external_inbound_router,
            host_secret_key_for_acme,
            endpoint: opts.endpoint,
            server_configs,
            hosting_alpns_tx,
            acl,
            http_proxy,
            game_host,
            stream_registry,
            stream_host,
            dial_guard: opts.dial_guard,
            inbound_runtime: opts.inbound_runtime,
            inbound_conn_sem: Arc::new(Semaphore::new(opts.max_inbound_connections)),
            max_inbound_connections: opts.max_inbound_connections,
            ca_report,
            revocation_push_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_REVOCATION_PUSHES)),
            shares_tx,
            pen_admission,
            reload_lock: Mutex::new(()),
            share_commit_lock: std::sync::Mutex::new(()),
            #[cfg(unix)]
            sighup: Mutex::new(None),
            pid_file_guard: std::sync::Mutex::new(None),
        }))
    }

    /// Returns `true` if this server was started via [`Self::start_embedded`].
    pub const fn is_embedded(&self) -> bool {
        self.embedded
    }

    /// Returns the live [`DialGuard`] enforced by this server's HTTP and game upstreams.
    pub fn dial_guard(&self) -> &DialGuard {
        &self.dial_guard
    }

    /// Returns the Tokio runtime handle used for inbound hosting tasks (the configured
    /// dedicated bounded inbound runtime in embedded mode, or the current runtime).
    pub fn inbound_runtime_handle(&self) -> tokio::runtime::Handle {
        self.inbound_runtime
            .clone()
            .unwrap_or_else(tokio::runtime::Handle::current)
    }

    /// Returns the number of currently available global inbound QUIC connection permits.
    pub fn available_inbound_connection_permits(&self) -> usize {
        self.inbound_conn_sem.available_permits()
    }

    /// Handles an in-process `tokio::io::duplex` self-dial `ALPN_WEB` stream on this
    /// server's bounded inbound runtime, enforcing full single-SAN TLS 1.3 + RFC 9113
    /// Triple-Lock + `AclController` + `Set-Cookie` guard + header sanitization.
    ///
    /// Security invariant (`@swinherd` `#5425` Condition 1): peer identity is unconditionally
    /// derived inside `HostdServer` from `self.endpoint.local_peer_id()`; callers can never
    /// supply or spoof a different `peer_pubkey`.
    pub fn handle_self_dial_web_stream(
        self: &Arc<Self>,
        stream: tokio::io::DuplexStream,
        stream_cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<Result<()>> {
        let local_peer = Ed25519PublicKey(self.endpoint.local_peer_id());
        let proxy = Arc::clone(&self.http_proxy);
        let handle = self.inbound_runtime_handle();
        handle.spawn(async move {
            proxy
                .handle_self_dial_duplex_web_stream(local_peer, stream, stream_cancel)
                .await
        })
    }

    /// Returns this host's local `PeerEndpointAddr` (Ed25519 peer ID + direct & relay addrs).
    pub fn local_addr(&self) -> PeerEndpointAddr {
        self.endpoint.local_addr()
    }

    /// Returns the underlying `ManagedPenEndpoint`.
    pub fn endpoint(&self) -> &Arc<ManagedPenEndpoint> {
        &self.endpoint
    }

    /// Returns the [`AclController`] for revocation ingestion and session inspection.
    pub fn acl(&self) -> &Arc<AclController> {
        &self.acl
    }

    /// Cancels all active ACL sessions and closes all tracked inbound QUIC connections
    /// with `close_code` and `reason` (used during embedded teardown after `run_task.abort()`).
    pub fn cancel_all_sessions_and_connections(&self, close_code: u32, reason: &[u8]) {
        self.acl
            .cancel_all_sessions_and_connections(close_code, reason);
    }

    /// Returns the [`HttpProxyServer`].
    pub fn http_proxy(&self) -> &Arc<HttpProxyServer> {
        &self.http_proxy
    }

    /// Returns the [`GameHostServer`].
    pub fn game_host(&self) -> &Arc<GameHostServer> {
        &self.game_host
    }

    /// Returns the live [`StreamHostRegistry`] backing `ALPN_STREAM` listeners on this server.
    pub fn stream_registry(&self) -> &Arc<StreamHostRegistry> {
        &self.stream_registry
    }

    /// Returns the [`StreamHostServer`] handling inbound `ALPN_STREAM` connections.
    pub fn stream_host(&self) -> &Arc<StreamHostServer> {
        &self.stream_host
    }

    /// Recomputes and applies the exact deterministic ALPN union onto this server's
    /// endpoint based on current local shares, UDP/TCP+UDP `ALPN_GAME` listeners, and TCP
    /// `ALPN_STREAM` listeners.
    ///
    /// When running under an external daemon-owned inbound router
    /// (`external_inbound_router = true`), publishes the updated hosting ALPNs via
    /// [`Self::subscribe_hosting_alpns`] without mutating `endpoint.set_alpns(...)` directly
    /// so non-hosting ALPNs (such as `ALPN_SEND`) are preserved atomically.
    ///
    /// Fails closed to an empty ALPN list if this server has been stopped, quarantined,
    /// or failed closed due to an unverified authority state.
    pub fn recompute_alpns(&self) -> Result<Vec<Vec<u8>>> {
        let alpns = if self.acl.is_stopped()
            || self.acl.is_self_revoked()
            || self.acl.is_unverified_fail_closed()
        {
            Vec::new()
        } else {
            let has_web_or_folder_shares = !self.shares_tx.borrow().is_empty();
            let has_game_listeners = !self.game_host.is_empty();
            let has_stream_listeners = !self.stream_registry.is_empty();
            compute_endpoint_alpns(
                has_web_or_folder_shares,
                has_game_listeners,
                has_stream_listeners,
            )
        };
        self.hosting_alpns_tx.send_replace(alpns.clone());
        if !self.external_inbound_router {
            self.endpoint.set_alpns(alpns.clone())?;
        }
        self.server_configs.refresh_fallbacks(&self.endpoint, &alpns);
        Ok(alpns)
    }

    /// Returns the hosting ALPNs currently desired by this [`HostdServer`] (`[]` when stopped,
    /// quarantined, or failed closed).
    pub fn desired_hosting_alpns(&self) -> Vec<Vec<u8>> {
        if self.acl.is_stopped()
            || self.acl.is_self_revoked()
            || self.acl.is_unverified_fail_closed()
        {
            return Vec::new();
        }
        self.hosting_alpns_tx.borrow().clone()
    }

    /// Subscribes to live changes in this server's desired hosting ALPNs.
    pub fn subscribe_hosting_alpns(&self) -> watch::Receiver<Vec<Vec<u8>>> {
        self.hosting_alpns_tx.subscribe()
    }

    /// Returns `true` iff any registered `ALPN_STREAM` service permits relay fallback.
    pub fn any_stream_allows_relay(&self) -> bool {
        self.stream_registry.any_allow_relay()
    }

    /// Returns `true` iff at least one `ALPN_STREAM` listener is registered.
    pub fn has_stream_listeners(&self) -> bool {
        !self.stream_registry.is_empty()
    }

    /// Returns the pre-built per-ALPN [`iroh::endpoint::ServerConfig`] for a hosting ALPN
    /// (`ALPN_WEB`, `ALPN_GAME`, `ALPN_STREAM`, `ALPN_REVOCATION_PUSH`), or `None` for any
    /// non-hosting ALPN.
    pub fn server_config_for_alpn(&self, alpn: &[u8]) -> Option<Arc<iroh::endpoint::ServerConfig>> {
        match alpn {
            ALPN_WEB => Some(Arc::clone(&self.server_configs.web)),
            ALPN_GAME => Some(Arc::clone(&self.server_configs.game)),
            ALPN_STREAM => Some(if self.stream_registry.any_allow_relay() {
                Arc::clone(&self.server_configs.stream_relayed)
            } else {
                Arc::clone(&self.server_configs.stream_direct)
            }),
            ALPN_REVOCATION_PUSH => Some(Arc::clone(&self.server_configs.revocation_push)),
            _ => None,
        }
    }

    /// Dispatches an accepted hosting QUIC connection routed by an external daemon-owned
    /// inbound router, enforcing identical pre-dispatch ACL, per-peer limits, window
    /// promotion/clamping, and `ALPN_REVOCATION_PUSH` handling as [`Self::run`].
    pub async fn dispatch_routed_connection(
        self: &Arc<Self>,
        conn: IrohPeerConnection,
        cancel: CancellationToken,
    ) {
        self.dispatch_connection(conn, cancel).await;
    }

    /// Returns the startup CA bundle resolution report.
    pub fn ca_report(&self) -> &CaBundleReport {
        &self.ca_report
    }

    /// Returns a snapshot of the currently active verified local share table.
    pub fn active_shares(&self) -> Vec<ShareConfig> {
        self.shares_tx.borrow().clone()
    }

    /// Returns the list of `hostd`'s own bound/configured ports that are always refused
    /// as loopback/local share targets.
    pub fn forbidden_self_ports(&self) -> Vec<u16> {
        build_hostd_target_policy(&self.endpoint, &self.config, &self.dial_guard)
            .forbidden_self_ports
    }

    /// Returns the active PID file path if a PID file was written for this daemon.
    pub fn pid_file_path(&self) -> Option<PathBuf> {
        self.pid_file_guard
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|p| p.path().to_path_buf()))
    }

    /// Returns the effective `cert_status.json` path configured for this daemon.
    pub fn cert_status_file_path(&self) -> Option<PathBuf> {
        self.config.effective_cert_status_file()
    }

    /// Returns the currently active verified [`PenSlugBinding`] held in memory, if any (`C5`).
    pub fn active_pen_slug_binding(&self) -> Option<PenSlugBinding> {
        self.pen_admission.load().pen_slug_binding.clone()
    }

    /// Returns the currently active [`SignupAdmissionVoucher`] held in memory, if any (`L1`).
    pub fn active_admission_voucher(&self) -> Option<SignupAdmissionVoucher> {
        self.pen_admission.load().admission_voucher.clone()
    }

    /// Returns a consistent snapshot of the currently active `(pen_slug_binding, admission_voucher)` pair.
    pub fn active_pen_admission(&self) -> PenAdmissionState {
        (**self.pen_admission.load()).clone()
    }

    /// Atomically reloads both `pen_slug_binding` and `admission_voucher` from
    /// `config.config_path` (`hostd.json`) if configured, verifying them together against the
    /// current live Layer-0 [`AuthorityState`] (`C5`, `L1`):
    /// - Valid active-epoch binding and structurally valid matching voucher -> swaps the pair
    ///   atomically into the live ACME worker slot and wakes ACME.
    /// - Stale prior-epoch binding (`binding.owner_epoch < state.owner_epoch()`) -> logs a
    ///   warning and clears `pen_slug_binding` to `None` while preserving the valid voucher and
    ///   keeping `hostd` online.
    /// - Forged signature, wrong `group_id`, invalid slug, future `owner_epoch`, structurally
    ///   invalid voucher, or `voucher.pen_slug != binding.pen_slug` -> fails closed WITHOUT
    ///   mutating either live `pen_slug_binding` or live `admission_voucher`.
    pub async fn reload_pen_admission(&self) -> Result<PenAdmissionState> {
        let _guard = self.reload_lock.lock().await;
        let (candidate_binding, candidate_voucher) =
            if let Some(ref cfg_path) = self.config.config_path {
                let path = cfg_path.clone();
                let expected_gid = self.config.group_id;
                tokio::task::spawn_blocking(move || {
                    let mut reloaded = HostdConfig::load_from_file_unvalidated(&path)?;
                    if reloaded.group_id != expected_gid {
                        return Err(HostdError::Config(format!(
                            "reloaded hostd config group_id {} does not match running group_id {}",
                            reloaded.group_id.to_hex(),
                            expected_gid.to_hex()
                        )));
                    }
                    if let Some(ref binding) = reloaded.pen_slug_binding {
                        validate_pen_slug_binding_shape(expected_gid, binding)?;
                    }
                    if let Some(ref voucher) = reloaded.admission_voucher {
                        validate_admission_voucher_for_hostd(
                            expected_gid,
                            reloaded.pen_slug_binding.as_ref(),
                            voucher,
                        )?;
                    }
                    Ok::<_, HostdError>((
                        reloaded.pen_slug_binding.take(),
                        reloaded.admission_voucher.take(),
                    ))
                })
                .await
                .map_err(|err| {
                    HostdError::Config(format!("pen admission reload task panicked: {err}"))
                })??
            } else {
                let current = self.pen_admission.load_full();
                (
                    current.pen_slug_binding.clone(),
                    current.admission_voucher.clone(),
                )
            };

        self.apply_pen_admission_update(candidate_binding, candidate_voucher)
            .await
    }

    /// Atomically updates in-memory `pen_slug_binding` and `admission_voucher` for embedded
    /// daemon hosting without reading `hostd.json` from disk, enforcing identical fail-closed
    /// signature/epoch/voucher validation as [`Self::reload_pen_admission`].
    pub async fn update_pen_admission(
        &self,
        candidate_binding: Option<PenSlugBinding>,
        candidate_voucher: Option<SignupAdmissionVoucher>,
    ) -> Result<PenAdmissionState> {
        let _guard = self.reload_lock.lock().await;
        self.apply_pen_admission_update(candidate_binding, candidate_voucher)
            .await
    }

    async fn apply_pen_admission_update(
        &self,
        candidate_binding: Option<PenSlugBinding>,
        candidate_voucher: Option<SignupAdmissionVoucher>,
    ) -> Result<PenAdmissionState> {
        if let Some(ref voucher) = candidate_voucher {
            validate_admission_voucher_for_hostd(
                self.config.group_id,
                candidate_binding.as_ref(),
                voucher,
            )?;
        }

        let resolved_binding = match candidate_binding {
            None => None,
            Some(binding) => {
                validate_pen_slug_binding_shape(self.config.group_id, &binding)?;
                match self.acl.verify_pen_slug_binding_status(&binding).await? {
                    PenSlugBindingStatus::Active => Some(binding),
                    PenSlugBindingStatus::Stale {
                        binding_owner_epoch,
                        active_owner_epoch,
                    } => {
                        warn!(
                            binding_owner_epoch,
                            active_owner_epoch,
                            "hostd carries stale pen_slug_binding from superseded owner_epoch; clearing in-memory binding and keeping hostd online"
                        );
                        None
                    }
                }
            }
        };

        let next = PenAdmissionState {
            pen_slug_binding: resolved_binding,
            admission_voucher: candidate_voucher,
        };
        self.pen_admission.store(Arc::new(next.clone()));
        self.acl.notify_state_changed();
        Ok(next)
    }

    /// Atomically replaces the active share routing tables from an in-memory list of
    /// [`ShareConfig`]s (used by embedded daemon hosting) using this server's live
    /// [`DialGuard`] and [`TargetValidationPolicy`].
    ///
    /// Fails closed without mutating any live HTTP/Folder/Game routes if validation or
    /// backend preparation fails for any share.
    pub fn set_shares_from_configs(&self, shares: Vec<ShareConfig>) -> Result<usize> {
        if self.acl.is_stopped() {
            return Err(HostdError::Forbidden("host stopped".to_owned()));
        }
        let target_policy =
            build_hostd_target_policy(&self.endpoint, &self.config, &self.dial_guard);
        let mut effective = Vec::with_capacity(shares.len());
        let mut seen_fqdns = HashSet::with_capacity(shares.len());

        for share in shares {
            if self.config.sealed_sidecar
                && !matches!(share.target, UpstreamTarget::UnixSocket { .. })
            {
                return Err(HostdError::Config(format!(
                    "sealed sidecar mode permits ONLY UnixSocket share targets; share {:?} is forbidden",
                    share.fqdn
                )));
            }
            let parsed = share.validate(&self.config.pen_apex, &self.config.upstream_policy)?;
            enforce_inline_share_policy(&share, &target_policy, true)?;
            if !seen_fqdns.insert(parsed.as_str().to_owned()) {
                return Err(HostdError::Config(format!(
                    "duplicate share FQDN {:?} in share update",
                    parsed.as_str()
                )));
            }
            effective.push((share, self.config.upstream_policy));
        }

        let prepared_http = self
            .http_proxy
            .prepare_shares_with_policy(&effective, &target_policy)?;
        let share_configs: Vec<ShareConfig> = effective.into_iter().map(|(s, _)| s).collect();

        let _commit_guard = self.share_commit_lock.lock().expect("poisoned");
        let removed_http = self.http_proxy.commit_prepared_shares(prepared_http);
        let count = share_configs.len();
        self.shares_tx.send_replace(share_configs);
        self.recompute_alpns()?;

        info!(
            shares = count,
            removed_http = removed_http.len(),
            "updated hogman-hostd share routes from configs"
        );
        Ok(count)
    }

    /// Atomically reloads local shares from `config.shares_file` (merged with inline
    /// `config.shares`), enforcing `0600`/`0400` + `O_NOFOLLOW` file security and full
    /// target validation (SSRF allowlist, folder symlink rejection, and forbidden `hostd`
    /// self-ports).
    ///
    /// Fails closed WITHOUT modifying existing live HTTP/Folder routes or ACME
    /// state if reading, parsing, validating, or preparing any share fails.
    ///
    /// Returns the new total number of active shares on success.
    pub async fn reload_shares(&self) -> Result<usize> {
        let _guard = self.reload_lock.lock().await;
        let target_policy =
            build_hostd_target_policy(&self.endpoint, &self.config, &self.dial_guard);
        let config = self.config.clone();
        let http_proxy = Arc::clone(&self.http_proxy);

        let prepared = tokio::task::spawn_blocking(move || {
            let effective = config.resolve_effective_shares(&target_policy)?;
            let prepared_http =
                http_proxy.prepare_shares_with_policy(&effective, &target_policy)?;
            let share_configs: Vec<ShareConfig> = effective.into_iter().map(|(s, _)| s).collect();
            Ok::<_, HostdError>((share_configs, prepared_http))
        })
        .await
        .map_err(|err| HostdError::Config(format!("share reload task panicked: {err}")))??;

        let (share_configs, prepared_http) = prepared;
        let _commit_guard = self.share_commit_lock.lock().expect("poisoned");
        let removed_http = self.http_proxy.commit_prepared_shares(prepared_http);
        let count = share_configs.len();
        self.shares_tx.send_replace(share_configs);
        self.recompute_alpns()?;

        info!(
            shares = count,
            removed_http = removed_http.len(),
            "reloaded hogman-hostd local shares"
        );
        Ok(count)
    }

    /// Atomically reconciles persistent `ALPN_STREAM` listeners in [`Self::stream_registry`]
    /// against `specs`, enforcing `sealed_sidecar` UDS-only policy and this server's live
    /// [`DialGuard`], and immediately recomputes endpoint ALPNs (`RT-3`, `RT-7`).
    ///
    /// Fails closed without mutating any live listeners if validation or ephemeral collision
    /// checks fail for any spec.
    pub fn reload_streams(&self, specs: Vec<StreamServiceSpec>) -> Result<StreamReconcileOutcome> {
        if self.acl.is_stopped() {
            return Err(HostdError::Forbidden("host stopped".to_owned()));
        }
        if self.config.sealed_sidecar {
            for spec in &specs {
                if !matches!(spec.target, StreamTarget::UnixSocket(_)) {
                    return Err(HostdError::Config(format!(
                        "sealed sidecar mode permits ONLY UnixSocket stream targets; service {:?} is forbidden",
                        spec.service
                    )));
                }
            }
        }
        let outcome = self
            .stream_registry
            .reconcile_persistent(specs, &self.dial_guard)?;
        self.recompute_alpns()?;
        info!(
            added = outcome.added,
            updated = outcome.updated,
            removed = outcome.removed,
            unchanged = outcome.unchanged,
            total_persistent = outcome.total_persistent,
            "reconciled hogman-hostd persistent ALPN_STREAM listeners"
        );
        Ok(outcome)
    }

    /// Atomically reconciles persistent UDP / TCP+UDP `ALPN_GAME` listeners in
    /// [`Self::game_host`] against `specs`, immediately cancelling any active sessions for
    /// removed/retargeted routes or peers removed from `allowed_peers`, and recomputing
    /// endpoint ALPNs.
    pub fn reload_game_listeners(
        &self,
        specs: Vec<GameListenerSpec>,
    ) -> Result<GameReconcileOutcome> {
        if self.acl.is_stopped() {
            return Err(HostdError::Forbidden("host stopped".to_owned()));
        }
        if self.config.sealed_sidecar && !specs.is_empty() {
            return Err(HostdError::Config(
                "sealed sidecar mode permits ONLY UnixSocket TCP stream targets; UDP/TCP+UDP listeners are forbidden"
                    .to_owned(),
            ));
        }
        let outcome = self.game_host.reconcile_persistent(specs)?;
        self.recompute_alpns()?;
        info!(
            added = outcome.added,
            updated = outcome.updated,
            removed = outcome.removed,
            unchanged = outcome.unchanged,
            total_persistent = outcome.total_persistent,
            "reconciled hogman-hostd persistent ALPN_GAME listeners"
        );
        Ok(outcome)
    }

    /// Atomically reloads persistent TCP (`ALPN_STREAM`) AND UDP / TCP+UDP (`ALPN_GAME`)
    /// listeners from `config.streams_file` (enforcing `0600`/`0400` + `O_NOFOLLOW`,
    /// `sealed_sidecar` UDS-only policy, and this server's live [`DialGuard`]) and
    /// immediately recomputes endpoint ALPNs.
    ///
    /// Returns `Ok(None)` if `config.streams_file` is not configured. If the configured file
    /// was deleted (`ENOENT`), reconciles both registries to zero persistent listeners. Fails
    /// closed WITHOUT modifying existing live listeners if reading, parsing, or validating fails.
    pub async fn reload_streams_from_file(&self) -> Result<Option<StreamReconcileOutcome>> {
        let _guard = self.reload_lock.lock().await;
        let Some(streams_path) = self.config.streams_file.clone() else {
            return Ok(None);
        };
        let dial_guard = self.dial_guard.clone();
        let sealed_sidecar = self.config.sealed_sidecar;
        let pen_apex = self.config.pen_apex.clone();
        let upstream_policy = self.config.upstream_policy;
        let fallback_pen_slug = self
            .pen_admission
            .load()
            .pen_slug_binding
            .as_ref()
            .map(|b| b.pen_slug.clone());

        let (tcp_specs, game_specs) = tokio::task::spawn_blocking(
            move || -> Result<(Vec<StreamServiceSpec>, Vec<GameListenerSpec>)> {
                match LocalStreamsFile::load_from_file_optional(&streams_path)? {
                    Some(file) => file.to_listener_specs(
                        fallback_pen_slug.as_deref(),
                        &pen_apex,
                        upstream_policy,
                        &dial_guard,
                        sealed_sidecar,
                    ),
                    None => Ok((Vec::new(), Vec::new())),
                }
            },
        )
        .await
        .map_err(|err| HostdError::Config(format!("streams reload task panicked: {err}")))??;

        let tcp_outcome = self.reload_streams(tcp_specs)?;
        let game_outcome = self.reload_game_listeners(game_specs)?;
        Ok(Some(StreamReconcileOutcome {
            added: tcp_outcome.added + game_outcome.added,
            updated: tcp_outcome.updated + game_outcome.updated,
            removed: tcp_outcome.removed + game_outcome.removed,
            unchanged: tcp_outcome.unchanged + game_outcome.unchanged,
            total_persistent: tcp_outcome.total_persistent + game_outcome.total_persistent,
        }))
    }

    fn clear_share_routes(&self) {
        let default_policy = TargetValidationPolicy::default();
        let empty_http = self
            .http_proxy
            .prepare_shares_with_policy(&[], &default_policy)
            .expect("empty HTTP share table always prepares");
        let _commit_guard = self.share_commit_lock.lock().expect("poisoned");
        let _ = self.http_proxy.commit_prepared_shares(empty_http);
        self.shares_tx.send_replace(Vec::new());
    }

    fn cleanup_pid_file(&self) {
        if let Ok(mut guard) = self.pid_file_guard.lock()
            && let Some(mut pid_guard) = guard.take()
        {
            pid_guard.remove();
        }
    }

    /// Checks whether `peer` is a known non-revoked active member/owner/recovery key in the
    /// pen's `AuthorityState` **BEFORE** acquiring one of the 16 global `ALPN_REVOCATION_PUSH`
    /// semaphore slots (`#4322` Low). Unknown peers are rejected immediately with zero permit
    /// consumption.
    pub async fn try_acquire_revocation_push_permit(
        &self,
        peer: &Ed25519PublicKey,
    ) -> Result<tokio::sync::OwnedSemaphorePermit> {
        if !self.acl.is_known_push_peer(peer).await {
            return Err(HostdError::Forbidden(
                "unknown or revoked peer rejected before revocation-push semaphore".to_owned(),
            ));
        }
        Arc::clone(&self.revocation_push_sem)
            .try_acquire_owned()
            .map_err(|_| {
                HostdError::Protocol(format!(
                    "ALPN_REVOCATION_PUSH concurrency limit ({MAX_CONCURRENT_REVOCATION_PUSHES}) reached"
                ))
            })
    }

    /// Returns the number of currently available `ALPN_REVOCATION_PUSH` semaphore slots.
    pub fn available_revocation_push_permits(&self) -> usize {
        self.revocation_push_sem.available_permits()
    }

    /// Runs the accept loop, optional `hogman-registry` watch loop (standalone only), and
    /// optional background single-SAN ACME worker until `cancel` fires or this host itself is
    /// revoked into Quarantined state.
    pub async fn run(self: &Arc<Self>, cancel: CancellationToken) -> Result<()> {
        struct CancelOnDrop(CancellationToken);
        impl Drop for CancelOnDrop {
            fn drop(&mut self) {
                self.0.cancel();
            }
        }

        struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);
        impl AbortOnDrop {
            fn take(&mut self) -> Option<tokio::task::JoinHandle<()>> {
                self.0.take()
            }
            fn is_some(&self) -> bool {
                self.0.is_some()
            }
        }
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                if let Some(h) = self.0.take() {
                    h.abort();
                }
            }
        }

        struct EmbeddedTeardownGuard<'a> {
            server: &'a HostdServer,
            armed: bool,
        }
        impl Drop for EmbeddedTeardownGuard<'_> {
            fn drop(&mut self) {
                if self.armed && self.server.embedded {
                    self.server.acl.mark_stopped();
                    self.server.http_proxy.cert_resolver().clear();
                    self.server.clear_share_routes();
                    self.server.stream_registry.cancel_all();
                    self.server.game_host.cancel_all();
                    self.server.acl.cancel_all_sessions_and_connections(
                        HOSTD_CLOSE_CODE_REVOKED,
                        b"embedded hostd stopped",
                    );
                    self.server.hosting_alpns_tx.send_replace(Vec::new());
                    if !self.server.external_inbound_router {
                        let _ = self.server.endpoint.set_alpns(Vec::new());
                    }
                }
            }
        }

        let mut embedded_teardown_guard = EmbeddedTeardownGuard {
            server: self,
            armed: self.embedded,
        };
        let worker_cancel = cancel.child_token();
        let _worker_cancel_guard = CancelOnDrop(worker_cancel.clone());

        let mut watch_handle = AbortOnDrop(if self.embedded {
            None
        } else if let Some(mut watch_cfg) = self.config.registry_watch.clone() {
            if self.config.allow_insecure_http {
                watch_cfg.allow_insecure_http = true;
            }
            watch_cfg.validate(self.config.allow_insecure_http)?;
            let http_client =
                build_registry_watch_http_client(&watch_cfg, &self.ca_report.loaded_pem_certs)?;
            Some(spawn_registry_watch_loop(
                Arc::clone(&self.acl),
                watch_cfg,
                http_client,
                worker_cancel.clone(),
            ))
        } else {
            None
        });

        let initial_shares = self.shares_tx.borrow().clone();
        let mut acme_handle = AbortOnDrop(
            if let (Some(acme_cfg), Some(storage_dir)) =
                (&self.config.acme, &self.config.acme_storage_dir)
            {
                let host_secret_key_bytes = *self.host_secret_key_for_acme.as_bytes();
                Some(spawn_acme_worker(
                    AcmeWorkerParams {
                        acl: Arc::clone(&self.acl),
                        cert_resolver: Arc::clone(self.http_proxy.cert_resolver()),
                        pen_apex: self.config.pen_apex.clone(),
                        storage_dir: storage_dir.clone(),
                        cert_status_file: self.config.effective_cert_status_file(),
                        acme_config: acme_cfg.clone(),
                        pen_admission: Arc::clone(&self.pen_admission),
                        shares: initial_shares.clone(),
                        shares_watch: Some(self.shares_tx.subscribe()),
                        host_secret_key_bytes,
                        allow_insecure_http: self.config.allow_insecure_http,
                        clock: None,
                    },
                    worker_cancel.clone(),
                )?)
            } else {
                self.config.acme_storage_dir.as_ref().map(|storage_dir| {
                    spawn_cached_cert_watcher(
                        Arc::clone(&self.acl),
                        Arc::clone(self.http_proxy.cert_resolver()),
                        storage_dir.clone(),
                        self.shares_tx.subscribe(),
                        worker_cancel.clone(),
                    )
                })
            },
        );

        #[cfg(unix)]
        let mut sighup_watcher = if self.embedded {
            SighupWatcher(None)
        } else {
            SighupWatcher(Some(match self.sighup.lock().await.take() {
                Some(sig) => sig,
                None => tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?,
            }))
        };
        #[cfg(not(unix))]
        let mut sighup_watcher = SighupWatcher;

        let inbound_rt = self.inbound_runtime_handle();
        let self_revoked = self.acl.self_revoked_token();
        let mut stream_reg_rx = self.stream_registry.subscribe_changes();
        let mut game_reg_rx = self.game_host.subscribe_changes();
        let _ = self.recompute_alpns();
        info!(
            peer_id = %hex::encode(self.endpoint.local_peer_id()),
            shares = initial_shares.len(),
            game_listeners = self.game_host.len(),
            stream_listeners = self.stream_registry.len(),
            embedded = self.embedded,
            sealed_sidecar = self.config.sealed_sidecar,
            acme_enabled = acme_handle.is_some(),
            max_inbound_connections = self.max_inbound_connections,
            "hogman-hostd serving pen endpoint"
        );

        let mut quarantined = false;
        let mut stream_reg_open = true;
        let mut game_reg_open = true;
        if self.external_inbound_router {
            // Daemon-owned `PenInboundRouter` exclusively owns `endpoint.endpoint().accept()`
            // and `endpoint.set_alpns(...)`. This control loop handles quarantine, cancellation,
            // and live stream/game registry ALPN updates without racing `accept()`.
            loop {
                tokio::select! {
                    biased;
                    _ = self_revoked.cancelled() => {
                        quarantined = true;
                        self.http_proxy.cert_resolver().clear();
                        if self.acl.is_self_revoked() {
                            warn!(
                                embedded = self.embedded,
                                "hogman-hostd quarantined (no longer an active server in Layer-0 state); cleared TLS certificates and stopping hosting"
                            );
                        } else {
                            warn!(
                                embedded = self.embedded,
                                "hogman-hostd failed closed due to unverified authority state; cleared in-memory TLS certificates and stopping hosting"
                            );
                        }
                        break;
                    }
                    _ = cancel.cancelled() => break,
                    res = stream_reg_rx.changed(), if stream_reg_open => {
                        match res {
                            Ok(()) => {
                                if let Err(err) = self.recompute_alpns() {
                                    debug!(%err, "failed recomputing hosting ALPNs after stream registry update");
                                }
                            }
                            Err(_) => {
                                stream_reg_open = false;
                            }
                        }
                    }
                    res = game_reg_rx.changed(), if game_reg_open => {
                        match res {
                            Ok(()) => {
                                if let Err(err) = self.recompute_alpns() {
                                    debug!(%err, "failed recomputing hosting ALPNs after game listener registry update");
                                }
                            }
                            Err(_) => {
                                game_reg_open = false;
                            }
                        }
                    }
                }
            }
        } else {
            loop {
                let incoming_opt = tokio::select! {
                    biased;
                    _ = self_revoked.cancelled() => {
                        quarantined = true;
                        self.http_proxy.cert_resolver().clear();
                        if self.acl.is_self_revoked() {
                            warn!(
                                embedded = self.embedded,
                                "hogman-hostd quarantined (no longer an active server in Layer-0 state); cleared TLS certificates and stopping hosting"
                            );
                        } else {
                            warn!(
                                embedded = self.embedded,
                                "hogman-hostd failed closed due to unverified authority state; cleared in-memory TLS certificates and stopping hosting"
                            );
                        }
                        break;
                    }
                    _ = cancel.cancelled() => break,
                    res = stream_reg_rx.changed(), if stream_reg_open => {
                        match res {
                            Ok(()) => {
                                if let Err(err) = self.recompute_alpns() {
                                    debug!(%err, "failed recomputing endpoint ALPNs after stream registry update");
                                }
                            }
                            Err(_) => {
                                stream_reg_open = false;
                            }
                        }
                        continue;
                    }
                    res = game_reg_rx.changed(), if game_reg_open => {
                        match res {
                            Ok(()) => {
                                if let Err(err) = self.recompute_alpns() {
                                    debug!(%err, "failed recomputing endpoint ALPNs after game listener registry update");
                                }
                            }
                            Err(_) => {
                                game_reg_open = false;
                            }
                        }
                        continue;
                    }
                    _ = sighup_watcher.recv() => {
                        info!("SIGHUP received; reloading hogman-hostd local shares, streams, pen_slug_binding, and admission_voucher");
                        match self.reload_shares().await {
                            Ok(count) => {
                                info!(shares = count, "SIGHUP live share reload succeeded");
                            }
                            Err(err) => {
                                warn!(
                                    %err,
                                    "SIGHUP share reload failed validation; keeping existing verified share table"
                                );
                            }
                        }
                        match self.reload_streams_from_file().await {
                            Ok(Some(outcome)) => {
                                info!(
                                    added = outcome.added,
                                    updated = outcome.updated,
                                    removed = outcome.removed,
                                    unchanged = outcome.unchanged,
                                    total_persistent = outcome.total_persistent,
                                    "SIGHUP live streams reload succeeded"
                                );
                            }
                            Ok(None) => {}
                            Err(err) => {
                                warn!(
                                    %err,
                                    "SIGHUP streams reload failed validation; keeping existing verified stream listeners"
                                );
                            }
                        }
                        match self.reload_pen_admission().await {
                            Ok(state) => {
                                if let Some(ref binding) = state.pen_slug_binding {
                                    info!(
                                        owner_epoch = binding.owner_epoch,
                                        pen_slug = %binding.pen_slug,
                                        has_admission_voucher = state.admission_voucher.is_some(),
                                        "SIGHUP live pen_slug_binding and admission_voucher reload succeeded"
                                    );
                                } else {
                                    info!(
                                        has_admission_voucher = state.admission_voucher.is_some(),
                                        "SIGHUP pen admission reload completed with no active pen_slug_binding"
                                    );
                                }
                            }
                            Err(err) => {
                                warn!(
                                    %err,
                                    "SIGHUP pen_slug_binding/admission_voucher reload failed validation; keeping existing verified admission state"
                                );
                            }
                        }
                        continue;
                    }
                    inc = self.endpoint.endpoint().accept() => inc,
                };

                let Some(incoming) = incoming_opt else {
                    break;
                };

                let Ok(conn_permit) = Arc::clone(&self.inbound_conn_sem).try_acquire_owned() else {
                    warn!(
                        limit = self.max_inbound_connections,
                        "global inbound QUIC connection limit reached; refusing incoming connection"
                    );
                    incoming.refuse();
                    continue;
                };

                let server = Arc::clone(self);
                let conn_cancel = worker_cancel.child_token();
                inbound_rt.spawn(async move {
                    let _conn_permit = conn_permit;
                    if conn_cancel.is_cancelled() || server.acl.is_stopped() {
                        incoming.refuse();
                        return;
                    }
                    let accepting = match server.accept_incoming_with_per_alpn_config(incoming) {
                        Ok(Some(acc)) => acc,
                        Ok(None) => return,
                        Err(err) => {
                            debug!(%err, "incoming QUIC accept setup failed");
                            return;
                        }
                    };
                    let conn = tokio::select! {
                        biased;
                        _ = conn_cancel.cancelled() => {
                            return;
                        }
                        res = accepting => match res {
                            Ok(c) => IrohPeerConnection::new(c),
                            Err(err) => {
                                debug!(%err, "incoming QUIC handshake failed");
                                return;
                            }
                        },
                    };
                    server.dispatch_connection(conn, conn_cancel).await;
                });
            }
        }

        let was_true_self_revoked = self.acl.is_self_revoked();
        let was_unverified_fail_closed = self.acl.is_unverified_fail_closed();
        let was_halted_by_acl = quarantined
            || self_revoked.is_cancelled()
            || was_true_self_revoked
            || was_unverified_fail_closed;
        let close_reason: &[u8] = if was_true_self_revoked {
            b"host quarantined"
        } else if was_unverified_fail_closed {
            b"unverified authority state"
        } else if self.embedded {
            b"embedded hostd stopped"
        } else {
            b"hostd stopped"
        };
        if was_halted_by_acl || self.embedded {
            self.http_proxy.cert_resolver().clear();
        }
        // Mark stopped FIRST (SeqCst), clear routes/certs in embedded mode, and cancel all
        // active ACL sessions + connections BEFORE cancelling workers in BOTH embedded and
        // standalone modes so racing connections/streams cannot authorize during teardown.
        self.acl.mark_stopped();
        if self.embedded {
            self.http_proxy.cert_resolver().clear();
            self.clear_share_routes();
        }
        self.stream_registry.cancel_all();
        self.game_host.cancel_all();
        self.acl
            .cancel_all_sessions_and_connections(HOSTD_CLOSE_CODE_REVOKED, close_reason);
        worker_cancel.cancel();
        if let Some(h) = watch_handle.take() {
            h.abort();
        }
        if let Some(mut h) = acme_handle.take() {
            if was_halted_by_acl {
                if tokio::time::timeout(Duration::from_secs(2), &mut h)
                    .await
                    .is_err()
                {
                    h.abort();
                    let _ = h.await;
                }
            } else {
                h.abort();
            }
        }
        if was_true_self_revoked {
            self.http_proxy.cert_resolver().clear();
            if let Some(storage_dir) = self.config.acme_storage_dir.clone() {
                clear_acme_disk_certs_on_quarantine(storage_dir).await;
            }
        }
        if self.embedded {
            // Stop accepting new inbound hosting handshakes on the shared endpoint WITHOUT
            // shutting down the endpoint so outbound BlindConnectProxy stays alive.
            self.acl.mark_stopped();
            self.http_proxy.cert_resolver().clear();
            self.clear_share_routes();
            self.acl
                .cancel_all_sessions_and_connections(HOSTD_CLOSE_CODE_REVOKED, close_reason);
            self.hosting_alpns_tx.send_replace(Vec::new());
            if !self.external_inbound_router {
                let _ = self.endpoint.set_alpns(Vec::new());
            }
            embedded_teardown_guard.armed = false;
        } else {
            self.endpoint.shutdown().await;
            self.cleanup_pid_file();
        }
        Ok(())
    }

    /// Selects a pre-built per-ALPN [`iroh::endpoint::ServerConfig`] (or dynamic relay-clamped
    /// multi-ALPN fallback on multi-packet PQ ClientHello `None`) strictly after acquiring the
    /// inbound connection semaphore (`Sec P0-1`).
    fn accept_incoming_with_per_alpn_config(
        &self,
        incoming: iroh::endpoint::Incoming,
    ) -> std::result::Result<Option<iroh::endpoint::Accepting>, iroh::endpoint::ConnectionError>
    {
        let active_alpns = self.endpoint.alpns();
        if active_alpns.is_empty() {
            incoming.refuse();
            return Ok(None);
        }

        // Best-effort packet-1 ClientHello ALPN peek. Under `rustls/prefer-post-quantum`
        // (`X25519MLKEM768`), packet 1 typically holds only part of the ~1.5 KiB ClientHello,
        // so `decrypt().and_then(|d| d.alpns())` returns `None` and we fall through cleanly.
        let matched_alpn = incoming.decrypt().and_then(|decrypted| {
            let mut offered = Vec::new();
            for item in decrypted.alpns()? {
                match item {
                    Ok(proto) => offered.push(proto),
                    Err(_) => return None,
                }
            }
            if offered.is_empty() {
                return None;
            }
            // Match in server-preference order (`active_alpns`).
            active_alpns
                .iter()
                .find(|srv| offered.iter().any(|cli| cli.as_ref() == srv.as_slice()))
                .cloned()
        });

        let has_stream_listeners = !self.stream_registry.is_empty();
        let any_allow_relay = self.stream_registry.any_allow_relay();
        match matched_alpn.as_deref() {
            Some(ALPN_WEB) => incoming
                .accept_with(Arc::clone(&self.server_configs.web))
                .map(Some),
            Some(ALPN_GAME) => incoming
                .accept_with(Arc::clone(&self.server_configs.game))
                .map(Some),
            Some(ALPN_STREAM) => {
                let cfg = if any_allow_relay {
                    Arc::clone(&self.server_configs.stream_relayed)
                } else {
                    Arc::clone(&self.server_configs.stream_direct)
                };
                incoming.accept_with(cfg).map(Some)
            }
            Some(ALPN_REVOCATION_PUSH) => incoming
                .accept_with(Arc::clone(&self.server_configs.revocation_push))
                .map(Some),
            _ => {
                // Multi-packet PQ ClientHello (`None`) or unmatched ALPN:
                // - When any stream service allows relay, clamp the multi-ALPN fallback
                //   `send_window` to `256 KiB` (+ 5 s keepalive / 90 s idle) via `accept_with`.
                // - When direct-only stream listeners are registered, use the server-side
                //   direct-stream fallback (`8 MiB` send + 5 s keepalive / 90 s idle) so
                //   endpoint-wide defaults (`hogman-mobile` / `ALPN_WEB`) keep iroh's 30 s
                //   default idle timeout.
                // - Otherwise (web/game-only host) fall back cleanly to `incoming.accept()`.
                if any_allow_relay {
                    let fallback = self
                        .server_configs
                        .relay_clamped_fallback_for(&self.endpoint, &active_alpns);
                    incoming.accept_with(fallback).map(Some)
                } else if has_stream_listeners {
                    let fallback = self
                        .server_configs
                        .stream_direct_fallback_for(&self.endpoint, &active_alpns);
                    incoming.accept_with(fallback).map(Some)
                } else {
                    incoming.accept().map(Some)
                }
            }
        }
    }

    async fn dispatch_connection(
        self: &Arc<Self>,
        conn: IrohPeerConnection,
        cancel: CancellationToken,
    ) {
        if cancel.is_cancelled() || self.acl.is_stopped() {
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"host stopped");
            return;
        }
        let alpn = conn.alpn().to_vec();
        // Defense in depth: drop any connection whose negotiated ALPN is no longer in the
        // endpoint's active ALPN list (or desired hosting ALPNs when running under an external
        // inbound router, covering handshakes racing host teardown while `ALPN_SEND` stays on).
        let alpn_allowed = if self.external_inbound_router {
            self.desired_hosting_alpns()
                .iter()
                .any(|allowed| allowed == &alpn)
                && self.endpoint.alpns().iter().any(|allowed| allowed == &alpn)
        } else {
            self.endpoint.alpns().iter().any(|allowed| allowed == &alpn)
        };
        if !alpn_allowed {
            debug!(
                alpn = %String::from_utf8_lossy(&alpn),
                "rejecting inbound connection whose negotiated ALPN is disabled on endpoint"
            );
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"alpn disabled");
            return;
        }
        match alpn.as_slice() {
            ALPN_WEB => {
                let peer = Ed25519PublicKey(conn.remote_peer_id());
                let Ok(_conn_guard) = self
                    .acl
                    .register_and_authorize_connection(peer, Arc::new(conn.clone()))
                    .await
                else {
                    return;
                };
                // Promote receive window from fail-closed `256 KiB` to `8 MiB` strictly AFTER
                // ACL authorization succeeds (`Sec P0-1`).
                hogman_net::stream::promote_web_connection_receive_window(conn.inner());
                // Instantiate ONE shared lazy direct-path monitor for all multiplexed streams
                // on this `ALPN_WEB` QUIC connection (`#6167` / `#6170`).
                let web_path_ctx =
                    Arc::new(http_proxy::WebConnectionPathContext::new(conn.inner().clone()));

                loop {
                    let accepted = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {
                            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"host stopped");
                            break;
                        }
                        res = conn.accept_bi() => res,
                    };
                    let (send, recv) = match accepted {
                        Ok(pair) => pair,
                        Err(err) => {
                            debug!(%err, "ALPN_WEB connection ended");
                            break;
                        }
                    };
                    let proxy = Arc::clone(&self.http_proxy);
                    let stream_path_ctx = Arc::clone(&web_path_ctx);
                    self.inbound_runtime_handle().spawn(async move {
                        if let Err(err) = proxy
                            .handle_iroh_web_stream_with_path_context(
                                peer,
                                stream_path_ctx,
                                send,
                                recv,
                            )
                            .await
                        {
                            debug!(%err, "ALPN_WEB stream finished with error");
                        }
                    });
                }
            }
            ALPN_GAME => {
                hogman_net::stream::clamp_game_connection_receive_window(conn.inner());
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        conn.close(HOSTD_CLOSE_CODE_REVOKED, b"host stopped");
                    }
                    res = self.game_host.handle_connection(conn.clone()) => {
                        if let Err(err) = res {
                            debug!(%err, "ALPN_GAME connection finished with error");
                        }
                    }
                }
            }
            ALPN_STREAM => {
                if let Err(err) = self
                    .stream_host
                    .handle_connection(conn.clone(), cancel.clone())
                    .await
                {
                    debug!(%err, "ALPN_STREAM connection finished with error");
                }
            }
            ALPN_REVOCATION_PUSH => {
                // Direct Owner/member->hostd signed Layer-0 log push (zero cloud kill-switch).
                // Reject unknown/revoked peers BEFORE taking one of the 16 global semaphore slots
                // so unauthenticated peers cannot exhaust revocation-push capacity (#4322).
                let peer = Ed25519PublicKey(conn.remote_peer_id());
                let _push_permit = match self.try_acquire_revocation_push_permit(&peer).await {
                    Ok(permit) => permit,
                    Err(HostdError::Forbidden(_)) => {
                        debug!(
                            peer = %hex::encode(peer.as_bytes()),
                            "rejecting ALPN_REVOCATION_PUSH from unknown/revoked peer before semaphore"
                        );
                        conn.close(HOSTD_CLOSE_CODE_REVOKED, b"unknown push peer");
                        return;
                    }
                    Err(_) => {
                        warn!(
                            limit = MAX_CONCURRENT_REVOCATION_PUSHES,
                            "ALPN_REVOCATION_PUSH concurrency limit reached; rejecting excess push"
                        );
                        conn.close(HOSTD_CLOSE_CODE_REVOKED, b"revocation push busy");
                        return;
                    }
                };

                let accept_res = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        conn.close(HOSTD_CLOSE_CODE_REVOKED, b"host stopped");
                        return;
                    }
                    res = tokio::time::timeout(DEFAULT_LOG_PUSH_READ_TIMEOUT, conn.accept_bi()) => res,
                };
                if let Ok(Ok((send, recv))) = accept_res {
                    use tokio::io::AsyncWriteExt;
                    let mut stream = CancellableIrohBiStream::new(
                        send,
                        recv,
                        cancel.clone(),
                        HOSTD_CLOSE_CODE_REVOKED,
                    );
                    let push_res = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {
                            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"host stopped");
                            return;
                        }
                        res = tokio::time::timeout(
                            DEFAULT_LOG_PUSH_READ_TIMEOUT,
                            handle_direct_log_push_stream(&self.acl, &mut stream),
                        ) => res,
                    };
                    match push_res {
                        Ok(Ok(())) => {
                            let _ = stream.shutdown().await;
                            // Wait briefly for peer to read the RevocationAck and close cleanly
                            // before closing the QUIC connection (avoiding aborting unacked data).
                            let _ = tokio::time::timeout(
                                std::time::Duration::from_secs(2),
                                conn.inner().closed(),
                            )
                            .await;
                        }
                        Ok(Err(err)) => {
                            warn!(%err, "direct Layer-0 log push rejected");
                            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"invalid log push");
                        }
                        Err(_) => {
                            warn!("direct Layer-0 log push timed out");
                            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"log push timeout");
                        }
                    }
                } else {
                    conn.close(HOSTD_CLOSE_CODE_REVOKED, b"log push accept timeout");
                }
            }
            other => {
                warn!(
                    alpn = %String::from_utf8_lossy(other),
                    "rejecting connection with unsupported ALPN"
                );
                conn.close(HOSTD_CLOSE_CODE_REVOKED, b"unsupported ALPN");
            }
        }
    }
}

/// Builds the hardened `reqwest::Client` used by `HostdServer::run` for `hogman-registry`
/// watch/refetch traffic: ignores ambient proxy env vars (`.no_proxy()`), disables HTTP
/// redirects so signed `x-hogman-*` auth headers are never forwarded across redirects, and
/// enforces a 10-second TCP/TLS connect timeout.
pub(crate) fn build_registry_watch_http_client(
    watch_cfg: &crate::config::RegistryWatchConfig,
    loaded_pem_certs: &[rustls_pki_types::CertificateDer<'static>],
) -> Result<reqwest::Client> {
    let mut client_builder = reqwest::Client::builder()
        .no_proxy()
        .https_only(!watch_cfg.allow_insecure_http)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10));
    for cert in loaded_pem_certs {
        let req_cert = reqwest::Certificate::from_der(cert.as_ref()).map_err(|err| {
            HostdError::Tls(format!(
                "failed to parse CA bundle certificate DER for registry HTTP client: {err}"
            ))
        })?;
        client_builder = client_builder.add_root_certificate(req_cert);
    }
    client_builder
        .build()
        .map_err(|err| HostdError::Tls(format!("failed to build registry HTTP client: {err}")))
}

/// Safely deletes all cached single-SAN ACME certificates/keys in `storage_dir` on host
/// demotion (`SetDeviceHost(false)`) or self-revocation (`RevokeDevice(self)`), refusing to
/// traverse symlinks or non-directories.
pub async fn clear_acme_disk_certs_on_quarantine(storage_dir: std::path::PathBuf) {
    let res = tokio::task::spawn_blocking(move || {
        let meta = match std::fs::symlink_metadata(&storage_dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(hogman_acme::AcmeError::Storage(format!(
                    "failed inspecting ACME storage dir '{}': {err}",
                    storage_dir.display()
                )));
            }
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(hogman_acme::AcmeError::Storage(format!(
                "refusing ACME disk cert cleanup on symlink or non-directory '{}'",
                storage_dir.display()
            )));
        }
        let storage = hogman_acme::AcmeStorage::open(&storage_dir)?;
        storage.gc_deleted_shares(&std::collections::HashSet::new())
    })
    .await;
    match res {
        Ok(Ok(removed)) if !removed.is_empty() => {
            warn!(
                removed_count = removed.len(),
                "cleared cached ACME certificates from disk on host demotion/revocation"
            );
        }
        Ok(Ok(_)) => {}
        Ok(Err(err)) => {
            warn!(
                %err,
                "failed clearing cached ACME certificates from disk on host demotion/revocation"
            );
        }
        Err(err) => {
            warn!(
                %err,
                "ACME disk certificate cleanup task panicked on host demotion/revocation"
            );
        }
    }
}

fn validate_pen_slug_binding_shape(
    expected_group_id: GroupId,
    binding: &PenSlugBinding,
) -> Result<()> {
    if binding.group_id != expected_group_id {
        return Err(HostdError::Config(format!(
            "pen_slug_binding group_id {} does not match hostd config group_id {}",
            binding.group_id.to_hex(),
            expected_group_id.to_hex()
        )));
    }
    validate_pen_slug(&binding.pen_slug)
        .map_err(|err| HostdError::Config(format!("invalid pen_slug_binding pen_slug: {err}")))?;
    if binding.owner_epoch < 1 {
        return Err(HostdError::Config(
            "pen_slug_binding owner_epoch must be >= 1".to_owned(),
        ));
    }
    if binding.sig_alg != SigAlg::Ed25519 {
        return Err(HostdError::Config(format!(
            "unsupported pen_slug_binding sig_alg {:?}",
            binding.sig_alg
        )));
    }
    if binding.signature.len() != ED25519_SIG_LEN {
        return Err(HostdError::Config(format!(
            "pen_slug_binding signature must be {ED25519_SIG_LEN} bytes, got {}",
            binding.signature.len()
        )));
    }
    Ok(())
}

fn validate_admission_voucher_for_hostd(
    expected_group_id: GroupId,
    binding: Option<&PenSlugBinding>,
    voucher: &SignupAdmissionVoucher,
) -> Result<()> {
    voucher
        .validate()
        .map_err(|err| HostdError::Config(format!("invalid admission_voucher: {err}")))?;
    if voucher.group_id != expected_group_id.to_hex() {
        return Err(HostdError::Config(format!(
            "admission_voucher group_id {} does not match hostd config group_id {}",
            voucher.group_id,
            expected_group_id.to_hex()
        )));
    }
    if let Some(binding) = binding
        && voucher.pen_slug != binding.pen_slug
    {
        return Err(HostdError::Config(format!(
            "admission_voucher pen_slug {:?} does not match pen_slug_binding.pen_slug {:?}",
            voucher.pen_slug, binding.pen_slug
        )));
    }
    Ok(())
}

fn resolve_pen_slug_binding_for_state(
    authority_state: &AuthorityState,
    expected_group_id: GroupId,
    binding: Option<&PenSlugBinding>,
) -> Result<Option<PenSlugBinding>> {
    let Some(binding) = binding else {
        return Ok(None);
    };
    validate_pen_slug_binding_shape(expected_group_id, binding)?;
    match authority_state.verify_pen_slug_binding_status(binding)? {
        PenSlugBindingStatus::Active => Ok(Some(binding.clone())),
        PenSlugBindingStatus::Stale {
            binding_owner_epoch,
            active_owner_epoch,
        } => {
            warn!(
                binding_owner_epoch,
                active_owner_epoch,
                "dropping stale pen_slug_binding on startup after RotateOwner; hostd will continue serving shares until a current-epoch binding is reloaded via SIGHUP"
            );
            Ok(None)
        }
    }
}

fn build_hostd_target_policy(
    endpoint: &ManagedPenEndpoint,
    config: &HostdConfig,
    dial_guard: &DialGuard,
) -> TargetValidationPolicy {
    TargetValidationPolicy::with_self_listeners(
        dial_guard.snapshot_forbidden_ports(),
        endpoint
            .bound_sockets()
            .into_iter()
            .chain(config.bind_addrs.iter().copied())
            .chain(endpoint.local_addr().direct_addrs),
    )
    .with_forbidden_folder_roots(
        config
            .forbidden_folder_roots()
            .into_iter()
            .chain(dial_guard.forbidden_unix_prefixes().iter().cloned()),
    )
}

/// Pre-loads cached single-SAN TLS certificates from `config.acme_storage_dir` into
/// `cert_resolver` using the exact same fail-closed active-host, Frozen, PendingDelete,
/// and Layer-0 `CertGrant` checks shared by standalone `hogman hostd serve` and embedded
/// daemon hosting.
pub fn preload_cached_certs_for_config(
    config: &HostdConfig,
    authority_state: &AuthorityState,
    host_pubkey: &Ed25519PublicKey,
    cert_resolver: &ShareCertResolver,
    dial_guard: Option<&DialGuard>,
) -> Result<()> {
    let Some(acme_dir) = &config.acme_storage_dir else {
        return Ok(());
    };
    if !authority_state.is_host_active(host_pubkey) {
        return Ok(());
    }
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let storage = hogman_acme::AcmeStorage::open(acme_dir)?;
    let startup_policy = match dial_guard {
        Some(dg) => TargetValidationPolicy::with_self_listeners(
            dg.snapshot_forbidden_ports(),
            config.bind_addrs.iter().copied(),
        )
        .with_forbidden_folder_roots(
            config
                .forbidden_folder_roots()
                .into_iter()
                .chain(dg.forbidden_unix_prefixes().iter().cloned()),
        ),
        None => config.target_validation_policy(std::iter::empty()),
    };
    let initial_shares = config.resolve_effective_shares(&startup_policy)?;
    for (share, _) in &initial_shares {
        if authority_state.is_pending_delete() || authority_state.is_frozen() {
            info!(
                fqdn = %share.fqdn,
                "skipping cached single-SAN certificate on startup because pen is pending deletion or frozen"
            );
            continue;
        }
        if config.acme.is_some()
            && crate::acl::find_active_cert_grant_in_state(
                authority_state,
                host_pubkey,
                &share.scope,
                now_unix,
            )
            .is_none()
        {
            match storage.load_cert(&share.fqdn) {
                Ok(Some(_)) => {
                    warn!(
                        fqdn = %share.fqdn,
                        "skipping cached single-SAN certificate on startup because share has no active Layer-0 CertGrant"
                    );
                }
                Ok(None) => {
                    info!(
                        fqdn = %share.fqdn,
                        "no active Layer-0 CertGrant on startup; background ACME worker will issue once granted"
                    );
                }
                Err(err) => {
                    warn!(
                        fqdn = %share.fqdn,
                        %err,
                        "corrupt or unreadable cached single-SAN certificate on startup; ignoring while waiting for Layer-0 CertGrant"
                    );
                }
            }
            continue;
        }
        match storage.load_cert(&share.fqdn) {
            Ok(Some(stored)) => {
                match hogman_acme::build_certified_key(&stored.cert_pem, &stored.key_pem) {
                    Ok(certified_key) => {
                        cert_resolver.insert_cert(&share.fqdn, certified_key);
                    }
                    Err(err) => {
                        warn!(
                            fqdn = %share.fqdn,
                            %err,
                            "cached single-SAN certificate failed key/cert verification on startup; treating as cache miss so ACME worker can re-issue"
                        );
                    }
                }
            }
            Ok(None) => {
                if config.acme.is_some() {
                    info!(
                        fqdn = %share.fqdn,
                        "no cached single-SAN certificate yet; background ACME worker will issue once Layer-0 CertGrant is active"
                    );
                } else {
                    warn!(
                        "no cached single-SAN certificate found in ACME storage for configured share"
                    );
                    debug!(
                        fqdn = %share.fqdn,
                        "missing cached single-SAN certificate in ACME storage for share"
                    );
                }
            }
            Err(err) => {
                warn!(
                    fqdn = %share.fqdn,
                    %err,
                    "failed to load cached single-SAN certificate on startup; treating as cache miss so ACME worker can re-issue"
                );
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
struct SighupWatcher(Option<tokio::signal::unix::Signal>);

#[cfg(unix)]
impl SighupWatcher {
    async fn recv(&mut self) {
        match self.0.as_mut() {
            Some(sig) => {
                if sig.recv().await.is_none() {
                    self.0 = None;
                    std::future::pending::<()>().await;
                }
            }
            None => std::future::pending::<()>().await,
        }
    }
}

#[cfg(not(unix))]
struct SighupWatcher;

#[cfg(not(unix))]
impl SighupWatcher {
    async fn recv(&mut self) {
        std::future::pending::<()>().await
    }
}

#[cfg(test)]
mod nit2_tests {
    use super::*;
    use hogman_dag::{
        AddDeviceOp, DirectorySnapshot, EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk,
        HybridKemKeyPair, LogOp, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg,
        compute_key_commit, encrypt_directory, sign_device_pop, wrap_gmk,
    };
    use hogman_net::endpoint::PenEndpointConfig;
    use hogman_net::transport::PeerConnection;

    #[tokio::test]
    async fn swinherd_5425_nit2_dispatch_connection_drops_disabled_alpn() {
        hogman_net::ensure_crypto_provider();
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let owner_pk = owner_sk.public_key();
        let (gid, rec_bundle) =
            GeneratedRecoveryBundle::generate_for_genesis(&owner_pk, WrapAlg::X25519MlKem768)
                .unwrap();

        let host_sk = Ed25519SecretKey::generate().unwrap();
        let host_pk = host_sk.public_key();
        let host_kp = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
        let host_ek = host_kp.public_key().unwrap();
        let host_pop = sign_device_pop(&host_sk, &gid, &host_ek).unwrap();

        let gmk = Gmk::generate().unwrap();
        let key_commit = compute_key_commit(&gid, 1, 1, &gmk);
        let host_wrap = wrap_gmk(&gmk, &host_ek, &gid, 1, 1, &host_pk).unwrap();
        let rec_wrap = wrap_gmk(
            &gmk,
            &rec_bundle.ek_recovery,
            &gid,
            1,
            1,
            &rec_bundle.pk_recovery,
        )
        .unwrap();
        let dir = encrypt_directory(
            &gmk,
            &gid,
            1,
            1,
            1,
            &owner_pk,
            &DirectorySnapshot::default(),
        )
        .unwrap();

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_pk,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_pk,
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                initial_device_pubkey: host_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: host_ek,
                initial_device_pop: host_pop,
                initial_device_is_host: true,
                initial_device_wrap: host_wrap,
                recovery_wrap: rec_wrap,
                key_commit,
                directory: dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    gid,
                    now_unix - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap();

        let mut state = AuthorityState::from_genesis(genesis.clone()).unwrap();
        let peer_sk = Ed25519SecretKey::generate().unwrap();
        let peer_pk = peer_sk.public_key();
        let peer_kp = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
        let peer_ek = peer_kp.public_key().unwrap();
        let peer_pop = sign_device_pop(&peer_sk, &gid, &peer_ek).unwrap();
        let peer_wrap = wrap_gmk(&gmk, &peer_ek, &gid, 1, 1, &peer_pk).unwrap();
        let add_peer = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 2,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_pk,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: peer_pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: peer_ek,
                device_pop: peer_pop,
                is_host: false,
                device_wrap: peer_wrap,
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        state.apply_entry(add_peer, None).unwrap();

        let mut srv_ep_cfg =
            PenEndpointConfig::new(*gid.as_bytes(), *host_sk.as_bytes(), Vec::new());
        srv_ep_cfg.allow_relay_disabled = true;
        srv_ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        let srv_ep = ManagedPenEndpoint::bind(srv_ep_cfg).await.unwrap();

        let mut opts = EmbeddedHostdOptions::new(Arc::clone(&srv_ep));
        opts.host_secret_key = Some(Ed25519SecretKey::from_bytes(*host_sk.as_bytes()));
        let cfg = HostdConfig {
            group_id: gid,
            pen_apex: "p.hogman-test.jp.net".to_owned(),
            host_secret_key_hex: String::new(),
            host_secret_key_file: None,
            pinned_genesis_hash: Some(genesis.entry_hash().unwrap()),
            pinned_pk_owner: Some(owner_pk),
            min_owner_epoch: 1,
            allowed_relay_urls: Vec::new(),
            allow_relay_disabled: true,
            allow_insecure_http: true,
            bind_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            authority_log_path: None,
            acme_storage_dir: None,
            acme: None,
            pen_slug_binding: None,
            admission_voucher: None,
            registry_watch: None,
            ca_bundle: crate::sidecar::CaBundleConfig::default(),
            sealed_sidecar: false,
            upstream_policy: crate::ssrf::UpstreamPolicy::default(),
            shares: vec![ShareConfig {
                fqdn: "app--mypen.p.hogman-test.jp.net".to_owned(),
                scope: crate::config::ShareScope::RootPen,
                target: UpstreamTarget::Http {
                    url: url::Url::parse("http://127.0.0.1:18080").unwrap(),
                },
                direct_only: false,
            }],
            config_path: None,
            shares_file: None,
            streams_file: None,
            pid_file: None,
            cert_status_file: None,
            max_streams_per_peer: 16,
            max_requests_per_share: 16,
            tls_handshake_timeout_ms: 5_000,
            http_header_timeout_ms: 5_000,
        };
        let hostd = HostdServer::start_embedded(cfg, state, ShareCertResolver::new(), opts)
            .await
            .expect("start_embedded");

        let mut cli_ep_cfg =
            PenEndpointConfig::new(*gid.as_bytes(), *peer_sk.as_bytes(), Vec::new());
        cli_ep_cfg.allow_relay_disabled = true;
        cli_ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        let cli_ep = ManagedPenEndpoint::bind(cli_ep_cfg).await.unwrap();

        // Complete the QUIC handshake while ALPN_WEB is still enabled on srv_ep.
        let srv_addr = srv_ep.local_addr();
        let (cli_conn_res, srv_inc_opt) =
            tokio::join!(cli_ep.connect(srv_addr, ALPN_WEB), srv_ep.accept());
        let cli_conn = cli_conn_res.expect("peer connects while ALPN_WEB is enabled");
        let srv_conn = srv_inc_opt
            .expect("endpoint yielded incoming")
            .expect("server accepted handshake");

        // Simulate handshake racing `set_alpns([])`: disable ALPN_WEB BEFORE dispatch_connection.
        srv_ep.set_alpns(Vec::new()).expect("clear ALPNs");
        hostd
            .dispatch_connection(srv_conn, CancellationToken::new())
            .await;

        // Peer must observe the connection closed by dispatch_connection ("alpn disabled").
        let accept_err = tokio::time::timeout(Duration::from_secs(3), cli_conn.accept_bi())
            .await
            .expect("accept_bi must observe close frame promptly");
        assert!(
            accept_err.is_err(),
            "connection with disabled ALPN must be closed by dispatch_connection"
        );

        cli_ep.shutdown().await;
        srv_ep.shutdown().await;
    }

    #[test]
    fn preload_cached_certs_for_config_treats_corrupt_and_mismatched_certs_as_cache_miss() {
        use crate::config::ShareScope;
        use hogman_acme::{AcmeProvider, AcmeStorage, CertMetadata, StoredCertificate};

        hogman_net::ensure_crypto_provider();
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let owner_pk = owner_sk.public_key();
        let (gid, rec_bundle) =
            GeneratedRecoveryBundle::generate_for_genesis(&owner_pk, WrapAlg::X25519MlKem768)
                .unwrap();
        let host_sk = Ed25519SecretKey::generate().unwrap();
        let host_pk = host_sk.public_key();
        let host_kp = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
        let host_ek = host_kp.public_key().unwrap();
        let host_pop = sign_device_pop(&host_sk, &gid, &host_ek).unwrap();
        let gmk = Gmk::generate().unwrap();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_pk,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_pk,
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                initial_device_pubkey: host_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: host_ek,
                initial_device_pop: host_pop,
                initial_device_is_host: true,
                initial_device_wrap: wrap_gmk(
                    &gmk,
                    &host_kp.public_key().unwrap(),
                    &gid,
                    1,
                    1,
                    &host_pk,
                )
                .unwrap(),
                recovery_wrap: wrap_gmk(
                    &gmk,
                    &rec_bundle.ek_recovery,
                    &gid,
                    1,
                    1,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                key_commit: compute_key_commit(&gid, 1, 1, &gmk),
                directory: encrypt_directory(
                    &gmk,
                    &gid,
                    1,
                    1,
                    1,
                    &owner_pk,
                    &DirectorySnapshot::default(),
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    gid,
                    now_unix - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        let state = AuthorityState::from_genesis(genesis.clone()).unwrap();

        let temp_dir = std::env::temp_dir().join(format!(
            "hm-preload-selfheal-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let storage = AcmeStorage::open(&temp_dir).unwrap();
        let pen_apex = "p.hogman-test.example";
        let valid_fqdn = format!("valid--mypen.{pen_apex}");
        let mismatch_fqdn = format!("mismatch--mypen.{pen_apex}");
        let corrupt_fqdn = format!("corrupt--mypen.{pen_apex}");

        let mk_meta = |fqdn: &str| CertMetadata {
            fqdn: fqdn.to_owned(),
            provider: AcmeProvider::LetsEncrypt,
            ca_directory_url: "https://acme.example/directory".to_owned(),
            account_id: "acct-1".to_owned(),
            ari_cert_id: None,
            not_before_unix: now_unix - 60,
            not_after_unix: now_unix + 86_400 * 60,
            issued_at_unix: now_unix - 60,
            ari_next_check_unix: None,
            ari_window_start_unix: None,
            ari_window_end_unix: None,
            ari_selected_renew_unix: None,
            ari_explanation_url: None,
        };

        let valid_pair = rcgen::generate_simple_self_signed(vec![valid_fqdn.clone()]).unwrap();
        storage
            .save_cert(&StoredCertificate {
                cert_pem: valid_pair.cert.pem(),
                key_pem: valid_pair.signing_key.serialize_pem(),
                meta: mk_meta(&valid_fqdn),
            })
            .unwrap();

        let pair_a = rcgen::generate_simple_self_signed(vec![mismatch_fqdn.clone()]).unwrap();
        let pair_b = rcgen::generate_simple_self_signed(vec![mismatch_fqdn.clone()]).unwrap();
        storage
            .save_cert(&StoredCertificate {
                cert_pem: pair_a.cert.pem(),
                key_pem: pair_b.signing_key.serialize_pem(),
                meta: mk_meta(&mismatch_fqdn),
            })
            .unwrap();

        hogman_acme::storage::atomic_write_file(
            &storage.cert_bundle_path(&corrupt_fqdn).unwrap(),
            b"{corrupt json",
        )
        .unwrap();

        let mk_share = |fqdn: &str| ShareConfig {
            fqdn: fqdn.to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: url::Url::parse("http://127.0.0.1:8080").unwrap(),
            },
            direct_only: false,
        };

        let cfg = HostdConfig {
            group_id: gid,
            pen_apex: pen_apex.to_owned(),
            host_secret_key_hex: hex::encode(host_sk.as_bytes()),
            host_secret_key_file: None,
            pinned_genesis_hash: Some(genesis.entry_hash().unwrap()),
            pinned_pk_owner: Some(owner_pk),
            min_owner_epoch: 1,
            allowed_relay_urls: Vec::new(),
            allow_relay_disabled: true,
            allow_insecure_http: true,
            bind_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            authority_log_path: None,
            acme_storage_dir: Some(temp_dir.clone()),
            acme: None,
            pen_slug_binding: None,
            admission_voucher: None,
            registry_watch: None,
            ca_bundle: crate::sidecar::CaBundleConfig::default(),
            sealed_sidecar: false,
            upstream_policy: crate::ssrf::UpstreamPolicy::default(),
            shares: vec![
                mk_share(&valid_fqdn),
                mk_share(&mismatch_fqdn),
                mk_share(&corrupt_fqdn),
            ],
            config_path: None,
            shares_file: None,
            streams_file: None,
            pid_file: None,
            cert_status_file: None,
            max_streams_per_peer: 16,
            max_requests_per_share: 16,
            tls_handshake_timeout_ms: 5_000,
            http_header_timeout_ms: 5_000,
        };

        let resolver = ShareCertResolver::new();
        preload_cached_certs_for_config(&cfg, &state, &host_pk, &resolver, None)
            .expect("corrupt or mismatched cached certs must NOT abort startup");
        assert!(
            resolver.has_cert(&valid_fqdn),
            "valid sibling share cert must still preload"
        );
        assert!(!resolver.has_cert(&mismatch_fqdn));
        assert!(!resolver.has_cert(&corrupt_fqdn));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn hostd_server_start_scrubs_config_secret_hex_while_preserving_acme_key() {
        hogman_net::ensure_crypto_provider();
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<HostdConfig>();

        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let owner_pk = owner_sk.public_key();
        let (gid, rec_bundle) =
            GeneratedRecoveryBundle::generate_for_genesis(&owner_pk, WrapAlg::X25519MlKem768)
                .unwrap();
        let host_sk = Ed25519SecretKey::generate().unwrap();
        let host_pk = host_sk.public_key();
        let host_kp = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
        let host_ek = host_kp.public_key().unwrap();
        let host_pop = sign_device_pop(&host_sk, &gid, &host_ek).unwrap();
        let gmk = Gmk::generate().unwrap();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_pk,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_pk,
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                initial_device_pubkey: host_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: host_ek,
                initial_device_pop: host_pop,
                initial_device_is_host: true,
                initial_device_wrap: wrap_gmk(
                    &gmk,
                    &host_kp.public_key().unwrap(),
                    &gid,
                    1,
                    1,
                    &host_pk,
                )
                .unwrap(),
                recovery_wrap: wrap_gmk(
                    &gmk,
                    &rec_bundle.ek_recovery,
                    &gid,
                    1,
                    1,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                key_commit: compute_key_commit(&gid, 1, 1, &gmk),
                directory: encrypt_directory(
                    &gmk,
                    &gid,
                    1,
                    1,
                    1,
                    &owner_pk,
                    &DirectorySnapshot::default(),
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    gid,
                    now_unix - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        let state = AuthorityState::from_genesis(genesis.clone()).unwrap();

        let cfg = HostdConfig {
            group_id: gid,
            pen_apex: "p.hogman-test.example".to_owned(),
            host_secret_key_hex: hex::encode(host_sk.as_bytes()),
            host_secret_key_file: None,
            pinned_genesis_hash: Some(genesis.entry_hash().unwrap()),
            pinned_pk_owner: Some(owner_pk),
            min_owner_epoch: 1,
            allowed_relay_urls: Vec::new(),
            allow_relay_disabled: true,
            allow_insecure_http: true,
            bind_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            authority_log_path: None,
            acme_storage_dir: None,
            acme: None,
            pen_slug_binding: None,
            admission_voucher: None,
            registry_watch: None,
            ca_bundle: crate::sidecar::CaBundleConfig::default(),
            sealed_sidecar: false,
            upstream_policy: crate::ssrf::UpstreamPolicy::default(),
            shares: Vec::new(),
            config_path: None,
            shares_file: None,
            streams_file: None,
            pid_file: None,
            cert_status_file: None,
            max_streams_per_peer: 16,
            max_requests_per_share: 16,
            tls_handshake_timeout_ms: 5_000,
            http_header_timeout_ms: 5_000,
        };
        assert!(!cfg.host_secret_key_hex.is_empty());

        let server = HostdServer::start(cfg, state, ShareCertResolver::new())
            .await
            .expect("HostdServer::start succeeds");
        assert!(
            server.config.host_secret_key_hex.is_empty(),
            "HostdServer::start must scrub config.host_secret_key_hex immediately after key extraction"
        );
        assert_eq!(
            server.host_secret_key_for_acme.as_bytes(),
            host_sk.as_bytes(),
            "HostdServer must retain ZeroizeOnDrop host_secret_key_for_acme for ACME worker"
        );

        server.endpoint().shutdown().await;
    }
}
