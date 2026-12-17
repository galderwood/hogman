//! Standalone hardened `noq` QUIC Address Discovery (QAD) UDP `:7842` listener.
//!
//! Contracts implemented (V2 Blueprint Section 4.2.3):
//! - Speaks `ALPN_QUIC_ADDR_DISC = b"/iroh-qad/0"` with `send_observed_address_reports(true)`.
//! - Classical X25519-only `rustls::ServerConfig` backed by `aws_lc_rs::default_provider()`
//!   (no PQ ClientHello amplification on unauthenticated QAD probes).
//! - Issues stateless `incoming.retry()` when unvalidated or under load.
//! - Hard DoS bounds: `max_incoming(1024)`, global active-connection cap `4,096`,
//!   per-IP cap `2`, `60 s` idle timeout, and `5 min` hard max connection lifetime.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use dashmap::DashMap;
use iroh_relay::quic::{
    ALPN_QUIC_ADDR_DISC, QUIC_ADDR_DISC_CLOSE_CODE, QUIC_ADDR_DISC_CLOSE_REASON,
};
use noq::crypto::rustls::QuicServerConfig;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::metrics::RelayMetrics;
use crate::{DEFAULT_QAD_PORT, RelayError, Result, normalize_rate_limit_ip};

/// Default `noq::ServerConfig::max_incoming` limit.
pub const DEFAULT_QAD_MAX_INCOMING: usize = 1024;

/// Default global active QAD connection cap.
pub const DEFAULT_QAD_MAX_CONNECTIONS: usize = 4096;

/// Default per-source-IP concurrent QAD connection cap.
pub const DEFAULT_QAD_MAX_PER_IP: usize = 2;

/// Default QUIC idle timeout for QAD connections (60 s).
pub const DEFAULT_QAD_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Default hard maximum lifetime for any single QAD connection (5 min).
pub const DEFAULT_QAD_MAX_LIFETIME: Duration = Duration::from_secs(5 * 60);

/// Configuration for the standalone [`QadServer`].
pub struct QadServerConfig {
    pub bind_addr: SocketAddr,
    pub cert_chain: Vec<CertificateDer<'static>>,
    pub private_key: PrivateKeyDer<'static>,
    pub max_incoming: usize,
    pub max_connections: usize,
    pub max_per_ip: usize,
    pub idle_timeout: Duration,
    pub max_lifetime: Duration,
    /// When `true`, unvalidated Initial packets are challenged with stateless `incoming.retry()`.
    pub retry_unvalidated: bool,
    /// Active connection threshold at or above which unvalidated Initial packets always get `retry()`.
    pub retry_load_threshold: usize,
}

impl fmt::Debug for QadServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QadServerConfig")
            .field("bind_addr", &self.bind_addr)
            .field("cert_chain_len", &self.cert_chain.len())
            .field("private_key", &"<redacted>")
            .field("max_incoming", &self.max_incoming)
            .field("max_connections", &self.max_connections)
            .field("max_per_ip", &self.max_per_ip)
            .field("idle_timeout", &self.idle_timeout)
            .field("max_lifetime", &self.max_lifetime)
            .field("retry_unvalidated", &self.retry_unvalidated)
            .field("retry_load_threshold", &self.retry_load_threshold)
            .finish()
    }
}

impl QadServerConfig {
    /// Creates a hardened default QAD config (`max_incoming = 1024`, `max_connections = 4096`,
    /// `max_per_ip = 2`, `60 s` idle, `5 min` max lifetime, classical X25519).
    pub fn new(
        bind_addr: SocketAddr,
        cert_chain: Vec<CertificateDer<'static>>,
        private_key: PrivateKeyDer<'static>,
    ) -> Self {
        Self {
            bind_addr,
            cert_chain,
            private_key,
            max_incoming: DEFAULT_QAD_MAX_INCOMING,
            max_connections: DEFAULT_QAD_MAX_CONNECTIONS,
            max_per_ip: DEFAULT_QAD_MAX_PER_IP,
            idle_timeout: DEFAULT_QAD_IDLE_TIMEOUT,
            max_lifetime: DEFAULT_QAD_MAX_LIFETIME,
            retry_unvalidated: true,
            retry_load_threshold: DEFAULT_QAD_MAX_CONNECTIONS / 4,
        }
    }

    /// Convenience constructor binding to `0.0.0.0:7842`.
    pub fn default_v4(
        cert_chain: Vec<CertificateDer<'static>>,
        private_key: PrivateKeyDer<'static>,
    ) -> Self {
        Self::new(
            SocketAddr::from(([0, 0, 0, 0], DEFAULT_QAD_PORT)),
            cert_chain,
            private_key,
        )
    }
}

/// Builds a classical X25519-only `rustls::ServerConfig` using `aws-lc-rs` for QAD.
pub fn build_classical_x25519_server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
) -> Result<rustls::ServerConfig> {
    let default = aws_lc_rs::default_provider();
    let provider = Arc::new(CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519],
        ..default
    });
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| RelayError::Tls(format!("QAD TLS13 setup failed: {err}")))?
        .with_no_client_auth()
        .with_single_cert(cert_chain, private_key)
        .map_err(|err| RelayError::Tls(format!("QAD certificate setup failed: {err}")))?;
    tls.alpn_protocols = vec![ALPN_QUIC_ADDR_DISC.to_vec()];
    Ok(tls)
}

/// Running standalone QAD UDP server.
pub struct QadServer {
    local_addr: SocketAddr,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl fmt::Debug for QadServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QadServer")
            .field("local_addr", &self.local_addr)
            .finish()
    }
}

impl Drop for QadServer {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl QadServer {
    /// Spawns the standalone hardened `noq` QAD listener.
    pub fn spawn(config: QadServerConfig, metrics: Arc<RelayMetrics>) -> Result<Self> {
        let tls = build_classical_x25519_server_config(config.cert_chain, config.private_key)?;
        let quic_crypto = QuicServerConfig::try_from(tls)
            .map_err(|err| RelayError::Qad(format!("QuicServerConfig failed: {err}")))?;

        let mut server_config = noq::ServerConfig::with_crypto(Arc::new(quic_crypto));
        server_config.max_incoming(config.max_incoming);

        let mut transport = noq::TransportConfig::default();
        transport
            .max_concurrent_uni_streams(0u8.into())
            .max_concurrent_bidi_streams(0u8.into())
            .datagram_receive_buffer_size(None)
            .send_observed_address_reports(true)
            .max_idle_timeout(Some(
                config
                    .idle_timeout
                    .try_into()
                    .map_err(|err| RelayError::Qad(format!("invalid idle timeout: {err}")))?,
            ));
        server_config.transport_config(Arc::new(transport));

        let endpoint = noq::Endpoint::server(server_config, config.bind_addr)
            .map_err(|err| RelayError::Qad(format!("failed to bind QAD socket: {err}")))?;
        let local_addr = endpoint.local_addr()?;
        info!(%local_addr, "standalone QAD server listening");

        let cancel = CancellationToken::new();
        let loop_cancel = cancel.clone();
        let global_permits = Arc::new(Semaphore::new(config.max_connections.max(1)));
        let per_ip: Arc<DashMap<IpAddr, usize>> = Arc::new(DashMap::new());
        let max_per_ip = config.max_per_ip.max(1);
        let max_lifetime = config.max_lifetime;
        let retry_unvalidated = config.retry_unvalidated;
        let retry_load_threshold = config.retry_load_threshold;

        let task = tokio::spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = loop_cancel.cancelled() => break,
                    Some(res) = conns.join_next() => {
                        if let Err(err) = res && err.is_panic() {
                            warn!("QAD connection task panicked");
                        }
                    }
                    incoming_opt = endpoint.accept() => {
                        let Some(incoming) = incoming_opt else {
                            break;
                        };
                        let remote_ip = normalize_rate_limit_ip(incoming.remote_address().ip());
                        let active_now = metrics.qad_connections_active.load(Ordering::Relaxed).max(0) as usize;

                        if !incoming.remote_address_validated()
                            && (retry_unvalidated || active_now >= retry_load_threshold)
                        {
                            metrics.qad_retried_total.fetch_add(1, Ordering::Relaxed);
                            let _ = incoming.retry();
                            continue;
                        }

                        let Ok(global_permit) = global_permits.clone().try_acquire_owned() else {
                            metrics.qad_rejected_cap_total.fetch_add(1, Ordering::Relaxed);
                            incoming.refuse();
                            continue;
                        };

                        let Some(ip_guard) = IpCapGuard::try_acquire(per_ip.clone(), remote_ip, max_per_ip) else {
                            metrics.qad_rejected_cap_total.fetch_add(1, Ordering::Relaxed);
                            drop(global_permit);
                            incoming.refuse();
                            continue;
                        };

                        let task_metrics = metrics.clone();
                        conns.spawn(async move {
                            let _global_permit = global_permit;
                            let _ip_guard = ip_guard;
                            match incoming.await {
                                Ok(conn) => {
                                    task_metrics.qad_accepted_total.fetch_add(1, Ordering::Relaxed);
                                    task_metrics.qad_connections_active.fetch_add(1, Ordering::Relaxed);
                                    tokio::select! {
                                        _ = conn.closed() => {}
                                        _ = tokio::time::sleep(max_lifetime) => {
                                            conn.close(QUIC_ADDR_DISC_CLOSE_CODE, b"max lifetime");
                                        }
                                    }
                                    task_metrics.qad_connections_active.fetch_sub(1, Ordering::Relaxed);
                                }
                                Err(err) => {
                                    debug!(%err, "QAD handshake failed");
                                }
                            }
                        });
                    }
                }
            }

            endpoint.close(QUIC_ADDR_DISC_CLOSE_CODE, QUIC_ADDR_DISC_CLOSE_REASON);
            let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.wait_idle()).await;
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        Ok(Self {
            local_addr,
            cancel,
            task: Some(task),
        })
    }

    /// Returns the bound local UDP socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Gracefully shuts down the QAD server and waits for its supervisor task to exit.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

struct IpCapGuard {
    map: Arc<DashMap<IpAddr, usize>>,
    ip: IpAddr,
}

impl IpCapGuard {
    fn try_acquire(map: Arc<DashMap<IpAddr, usize>>, ip: IpAddr, limit: usize) -> Option<Self> {
        let mut entry = map.entry(ip).or_insert(0);
        if *entry >= limit {
            return None;
        }
        *entry += 1;
        drop(entry);
        Some(Self { map, ip })
    }
}

impl Drop for IpCapGuard {
    fn drop(&mut self) {
        self.map.remove_if_mut(&self.ip, |_, count| {
            *count = count.saturating_sub(1);
            *count == 0
        });
    }
}
