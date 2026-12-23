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

pub use cli::run_cli;

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use hogman_dag::{
    ALPN_GAME, ALPN_WEB, AuthorityState, ED25519_SIG_LEN, Ed25519PublicKey, Ed25519SecretKey,
    GroupId, PenSlugBinding, PenSlugBindingStatus, SigAlg, SignupAdmissionVoucher,
    validate_pen_slug,
};
use hogman_net::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
use hogman_net::transport::{IrohPeerConnection, PeerConnection, PeerEndpointAddr, PenTransport};
use thiserror::Error;
use tokio::sync::{Mutex, Semaphore, watch};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::acl::{
    ALPN_REVOCATION_PUSH, AclController, DEFAULT_LOG_PUSH_READ_TIMEOUT, HOSTD_CLOSE_CODE_REVOKED,
    MAX_CONCURRENT_REVOCATION_PUSHES, handle_direct_log_push_stream, spawn_registry_watch_loop,
};
use crate::acme_worker::{
    AcmeWorkerParams, PenAdmissionState, new_pen_admission_slot, spawn_acme_worker,
    spawn_cached_cert_watcher,
};
use crate::config::{
    HostdConfig, PidFileGuard, ShareConfig, TargetValidationPolicy, write_pid_file,
};
use crate::game_host::GameHostServer;
use crate::http_proxy::{CancellableIrohBiStream, HttpProxyConfig, HttpProxyServer, ShareCertResolver};
use crate::sidecar::{CaBundleReport, load_ca_bundle};

/// Crate semantic version.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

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

/// Top-level Hogman V2 host daemon wiring `hogman-dag`, `hogman-net`, `hogman-acme`,
/// Triple-Lock HTTPS/folder proxy, Direct-Only `ALPN_GAME` host, local-first revocation,
/// and live `SIGHUP` share reloading.
pub struct HostdServer {
    config: HostdConfig,
    endpoint: Arc<ManagedPenEndpoint>,
    acl: Arc<AclController>,
    http_proxy: Arc<HttpProxyServer>,
    game_host: Arc<GameHostServer>,
    ca_report: CaBundleReport,
    revocation_push_sem: Arc<Semaphore>,
    shares_tx: watch::Sender<Vec<ShareConfig>>,
    pen_admission: Arc<ArcSwap<PenAdmissionState>>,
    reload_lock: Mutex<()>,
    #[cfg(unix)]
    sighup: Mutex<Option<tokio::signal::unix::Signal>>,
    pid_file_guard: std::sync::Mutex<Option<PidFileGuard>>,
}

impl fmt::Debug for HostdServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostdServer")
            .field("config", &self.config)
            .field("acl", &self.acl)
            .field("http_proxy", &self.http_proxy)
            .field("game_host", &self.game_host)
            .finish()
    }
}

impl HostdServer {
    /// Initializes a [`HostdServer`] from local [`HostdConfig`], an initial verified
    /// Layer-0 [`AuthorityState`], and a [`ShareCertResolver`] (populated from
    /// `hogman-acme::CertManager` or local single-SAN certs).
    pub async fn start(
        config: HostdConfig,
        authority_state: AuthorityState,
        cert_resolver: Arc<ShareCertResolver>,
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

        let secret_bytes = config.secret_key_bytes()?;
        let host_sk = Ed25519SecretKey::from_bytes(secret_bytes);
        let host_pubkey = host_sk.public_key();
        if !authority_state.is_host_active(&host_pubkey) {
            return Err(HostdError::Forbidden(
                "device is not an active server (`is_host=false` or revoked); enroll with `hogman knock --server` to run hogman-hostd"
                    .to_owned(),
            ));
        }

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let ca_report = load_ca_bundle(&config.ca_bundle, None, now_unix)?;

        let mut ep_cfg = PenEndpointConfig::new(
            *config.group_id.as_bytes(),
            secret_bytes,
            config.allowed_relay_urls.clone(),
        );
        ep_cfg.allow_relay_disabled = config.allow_relay_disabled;
        ep_cfg.allow_insecure_http = config.allow_insecure_http;
        ep_cfg.bind_addrs = config.bind_addrs.clone();
        ep_cfg.alpns = vec![
            ALPN_WEB.to_vec(),
            ALPN_GAME.to_vec(),
            ALPN_REVOCATION_PUSH.to_vec(),
        ];
        ep_cfg.ca_mode = ca_report.to_net_ca_root_mode(config.sealed_sidecar);

        let endpoint = ManagedPenEndpoint::bind(ep_cfg).await?;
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
            tls_handshake_timeout: config.tls_handshake_timeout(),
            http_header_timeout: config.http_header_timeout(),
            upstream_dial_timeout: crate::ssrf::DEFAULT_UPSTREAM_DIAL_TIMEOUT,
        };
        let http_proxy = HttpProxyServer::new(
            Arc::clone(&acl),
            cert_resolver,
            proxy_cfg,
            ca_report.to_root_cert_store(),
        )?;
        let game_host = GameHostServer::new(Arc::clone(&acl), config.upstream_policy);

        let target_policy = build_hostd_target_policy(&endpoint, &config);
        let effective_shares = config.resolve_effective_shares(&target_policy)?;
        let prepared_http =
            http_proxy.prepare_shares_with_policy(&effective_shares, &target_policy)?;
        let prepared_game = game_host.prepare_shares_with_policy(&effective_shares)?;
        let _ = http_proxy.commit_prepared_shares(prepared_http);
        game_host.commit_prepared_shares(prepared_game);

        let initial_share_configs: Vec<ShareConfig> =
            effective_shares.into_iter().map(|(s, _)| s).collect();
        let (shares_tx, _) = watch::channel(initial_share_configs);

        #[cfg(unix)]
        let sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;

        let pid_file_guard = match config.effective_pid_file() {
            Some(pid_path) => Some(write_pid_file(&pid_path)?),
            None => None,
        };

        Ok(Arc::new(Self {
            config,
            endpoint,
            acl,
            http_proxy,
            game_host,
            ca_report,
            revocation_push_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_REVOCATION_PUSHES)),
            shares_tx,
            pen_admission,
            reload_lock: Mutex::new(()),
            #[cfg(unix)]
            sighup: Mutex::new(Some(sighup)),
            pid_file_guard: std::sync::Mutex::new(pid_file_guard),
        }))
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

    /// Returns the [`HttpProxyServer`].
    pub fn http_proxy(&self) -> &Arc<HttpProxyServer> {
        &self.http_proxy
    }

    /// Returns the [`GameHostServer`].
    pub fn game_host(&self) -> &Arc<GameHostServer> {
        &self.game_host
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
        build_hostd_target_policy(&self.endpoint, &self.config).forbidden_self_ports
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
        let (candidate_binding, candidate_voucher) = if let Some(ref cfg_path) = self.config.config_path
        {
            let path = cfg_path.clone();
            let expected_gid = self.config.group_id;
            tokio::task::spawn_blocking(move || {
                let reloaded = HostdConfig::load_from_file_unvalidated(&path)?;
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
                Ok::<_, HostdError>((reloaded.pen_slug_binding, reloaded.admission_voucher))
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
                            "hostd.json carries stale pen_slug_binding from superseded owner_epoch; clearing in-memory binding and keeping hostd online"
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

    /// Atomically reloads local shares from `config.shares_file` (merged with inline
    /// `config.shares`), enforcing `0600`/`0400` + `O_NOFOLLOW` file security and full
    /// target validation (SSRF allowlist, D-92 game ports, folder symlink rejection, and
    /// forbidden `hostd` self-ports).
    ///
    /// Fails closed WITHOUT modifying existing live HTTP/Folder/Game routes or ACME
    /// state if reading, parsing, validating, or preparing any share fails.
    ///
    /// Returns the new total number of active shares on success.
    pub async fn reload_shares(&self) -> Result<usize> {
        let _guard = self.reload_lock.lock().await;
        let target_policy = build_hostd_target_policy(&self.endpoint, &self.config);
        let config = self.config.clone();
        let http_proxy = Arc::clone(&self.http_proxy);
        let game_host = Arc::clone(&self.game_host);

        let prepared = tokio::task::spawn_blocking(move || {
            let effective = config.resolve_effective_shares(&target_policy)?;
            let prepared_http = http_proxy.prepare_shares_with_policy(&effective, &target_policy)?;
            let prepared_game = game_host.prepare_shares_with_policy(&effective)?;
            let share_configs: Vec<ShareConfig> = effective.into_iter().map(|(s, _)| s).collect();
            Ok::<_, HostdError>((share_configs, prepared_http, prepared_game))
        })
        .await
        .map_err(|err| HostdError::Config(format!("share reload task panicked: {err}")))??;

        let (share_configs, prepared_http, prepared_game) = prepared;
        let removed_http = self.http_proxy.commit_prepared_shares(prepared_http);
        self.game_host.commit_prepared_shares(prepared_game);
        let count = share_configs.len();
        self.shares_tx.send_replace(share_configs);

        info!(
            shares = count,
            removed_http = removed_http.len(),
            "reloaded hogman-hostd local shares"
        );
        Ok(count)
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

    /// Runs the accept loop, optional `hogman-registry` watch loop, and optional background
    /// single-SAN ACME worker until `cancel` fires or this host itself is revoked into
    /// Quarantined state.
    pub async fn run(self: &Arc<Self>, cancel: CancellationToken) -> Result<()> {
        let worker_cancel = cancel.child_token();

        let watch_handle = if let Some(mut watch_cfg) = self.config.registry_watch.clone() {
            if self.config.allow_insecure_http {
                watch_cfg.allow_insecure_http = true;
            }
            watch_cfg.validate(self.config.allow_insecure_http)?;
            let http_client = build_registry_watch_http_client(
                &watch_cfg,
                &self.ca_report.loaded_pem_certs,
            )?;
            Some(spawn_registry_watch_loop(
                Arc::clone(&self.acl),
                watch_cfg,
                http_client,
                worker_cancel.clone(),
            ))
        } else {
            None
        };

        let initial_shares = self.shares_tx.borrow().clone();
        let acme_handle = if let (Some(acme_cfg), Some(storage_dir)) =
            (&self.config.acme, &self.config.acme_storage_dir)
        {
            let host_secret_key_bytes = self.config.secret_key_bytes()?;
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
        };

        #[cfg(unix)]
        let mut sighup_watcher = SighupWatcher(Some(match self.sighup.lock().await.take() {
            Some(sig) => sig,
            None => tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?,
        }));
        #[cfg(not(unix))]
        let mut sighup_watcher = SighupWatcher;

        let self_revoked = self.acl.self_revoked_token();
        info!(
            peer_id = %hex::encode(self.endpoint.local_peer_id()),
            shares = initial_shares.len(),
            sealed_sidecar = self.config.sealed_sidecar,
            acme_enabled = acme_handle.is_some(),
            "hogman-hostd serving pen endpoint"
        );

        let mut quarantined = false;
        loop {
            let incoming_opt = tokio::select! {
                biased;
                _ = self_revoked.cancelled() => {
                    quarantined = true;
                    self.http_proxy.cert_resolver().clear();
                    warn!(
                        "hogman-hostd quarantined (no longer an active server in Layer-0 state); cleared TLS certificates and shutting down endpoint"
                    );
                    break;
                }
                _ = cancel.cancelled() => break,
                _ = sighup_watcher.recv() => {
                    info!("SIGHUP received; reloading hogman-hostd local shares, pen_slug_binding, and admission_voucher");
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

            let server = Arc::clone(self);
            let conn_cancel = worker_cancel.child_token();
            tokio::spawn(async move {
                let conn = match incoming.await {
                    Ok(c) => IrohPeerConnection::new(c),
                    Err(err) => {
                        debug!(%err, "incoming QUIC handshake failed");
                        return;
                    }
                };
                server.dispatch_connection(conn, conn_cancel).await;
            });
        }

        let was_self_revoked = quarantined || self_revoked.is_cancelled();
        if was_self_revoked {
            self.http_proxy.cert_resolver().clear();
        }
        worker_cancel.cancel();
        if let Some(h) = watch_handle {
            h.abort();
        }
        if let Some(mut h) = acme_handle {
            if was_self_revoked {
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
        if was_self_revoked {
            self.http_proxy.cert_resolver().clear();
            if let Some(storage_dir) = self.config.acme_storage_dir.clone() {
                clear_acme_disk_certs_on_quarantine(storage_dir).await;
            }
        }
        self.endpoint.shutdown().await;
        self.cleanup_pid_file();
        Ok(())
    }

    async fn dispatch_connection(
        self: &Arc<Self>,
        conn: IrohPeerConnection,
        cancel: CancellationToken,
    ) {
        let alpn = conn.alpn().to_vec();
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

                loop {
                    let accepted = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => break,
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
                    tokio::spawn(async move {
                        if let Err(err) = proxy.handle_iroh_web_stream(peer, send, recv).await {
                            debug!(%err, "ALPN_WEB stream finished with error");
                        }
                    });
                }
            }
            ALPN_GAME => {
                if let Err(err) = self.game_host.handle_connection(conn).await {
                    debug!(%err, "ALPN_GAME connection finished with error");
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

                let accept_res = tokio::time::timeout(
                    DEFAULT_LOG_PUSH_READ_TIMEOUT,
                    conn.accept_bi(),
                )
                .await;
                if let Ok(Ok((send, recv))) = accept_res {
                    use tokio::io::AsyncWriteExt;
                    let mut stream = CancellableIrohBiStream::new(
                        send,
                        recv,
                        cancel,
                        HOSTD_CLOSE_CODE_REVOKED,
                    );
                    let push_res = tokio::time::timeout(
                        DEFAULT_LOG_PUSH_READ_TIMEOUT,
                        handle_direct_log_push_stream(&self.acl, &mut stream),
                    )
                    .await;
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

async fn clear_acme_disk_certs_on_quarantine(storage_dir: std::path::PathBuf) {
    let res = tokio::task::spawn_blocking(move || {
        if std::fs::symlink_metadata(&storage_dir).is_err() {
            return Ok(Vec::new());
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
) -> TargetValidationPolicy {
    config.target_validation_policy(endpoint.local_addr().direct_addrs)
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
