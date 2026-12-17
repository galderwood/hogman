//! Server bootstrap helpers for `hogman-registry`: optional internal TLS 1.3 mTLS
//! listener, background reconciliation & GC loops, systemd readiness, and shutdown signals.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use hogman_registry::billing::BillingProofVerifier;
use hogman_registry::internal_api::{
    InternalApiState, InternalMtlsServer, RolePinRegistry, build_internal_mtls_server_config,
    load_certs_pem, load_private_key_pem, parse_sha256_pin_list,
};
use hogman_registry::relay_sync::{DEFAULT_RECONCILE_INTERVAL, RelaySyncService};
use hogman_registry::store::RegistryStore;
use hogman_registry::unix_now_secs;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::config::Cli;

pub(crate) async fn maybe_spawn_internal_server(
    cli: &Cli,
    store: &Arc<RegistryStore>,
    relay_sync: &Arc<RelaySyncService>,
) -> anyhow::Result<Option<InternalMtlsServer>> {
    let Some(internal_addr) = cli.internal_listen else {
        return Ok(None);
    };
    let cert_path = cli
        .internal_cert
        .as_deref()
        .context("--internal-cert is required when --internal-listen is set")?;
    let key_path = cli
        .internal_key
        .as_deref()
        .context("--internal-key is required when --internal-listen is set")?;
    let ca_path = cli
        .internal_ca
        .as_deref()
        .context("--internal-ca is required when --internal-listen is set")?;
    let billing_pk_path = cli
        .billing_pubkey_path
        .as_deref()
        .context("--billing-pubkey-path is required when --internal-listen is set")?;

    let server_certs = load_certs_pem(cert_path).context("load internal server cert")?;
    let server_key = load_private_key_pem(key_path).context("load internal server key")?;
    let ca_certs = load_certs_pem(ca_path).context("load internal client CA")?;
    let ns1_pins = parse_sha256_pin_list(&cli.ns1_pins_sha256, "ns1_pins_sha256")
        .context("parse --ns1-pins-sha256")?;
    let billing_pins = parse_sha256_pin_list(&cli.billing_pins_sha256, "billing_pins_sha256")
        .context("parse --billing-pins-sha256")?;
    let pin_registry =
        Arc::new(RolePinRegistry::new(ns1_pins, billing_pins).context("role pin registry")?);

    let billing_pk_raw = std::fs::read_to_string(billing_pk_path)
        .with_context(|| format!("read billing pubkey {}", billing_pk_path.display()))?;
    let billing_verifier = Arc::new(
        BillingProofVerifier::from_pem_or_hex(&billing_pk_raw)
            .context("parse billing verifying key")?,
    );

    let tls_cfg =
        build_internal_mtls_server_config(server_certs, server_key, ca_certs, pin_registry.clone())
            .context("build internal TLS 1.3 mTLS server config")?;
    let internal_state = InternalApiState::new(
        store.clone(),
        billing_verifier,
        relay_sync.clone(),
        pin_registry,
    );
    let srv = InternalMtlsServer::spawn(internal_addr, tls_cfg, internal_state)
        .await
        .context("start internal mTLS server")?;
    Ok(Some(srv))
}

pub(crate) fn spawn_reconcile_task(
    relay_sync: Arc<RelaySyncService>,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if relay_sync.relay_count() == 0 {
            return;
        }
        let mut interval = tokio::time::interval(DEFAULT_RECONCILE_INTERVAL);
        interval.tick().await;
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = interval.tick() => {
                    if let Err(err) = relay_sync.push_full_snapshot_all().await {
                        warn!(%err, "periodic relay ACL snapshot reconciliation failed");
                    }
                }
            }
        }
    })
}

pub(crate) fn spawn_gc_task(
    store: Arc<RegistryStore>,
    interval_dur: Duration,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(interval_dur);
        interval.tick().await;
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = interval.tick() => {
                    match store.gc_expired(unix_now_secs()) {
                        Ok(rep) => {
                            if rep.log_entries_deleted > 0
                                || rep.wrap_blobs_deleted > 0
                                || rep.checkpoint_blobs_deleted > 0
                                || rep.pending_invites_deleted > 0
                            {
                                info!(?rep, "30-day retention GC removed expired rows");
                            }
                        }
                        Err(err) => warn!(%err, "30-day retention GC failed"),
                    }
                }
            }
        }
    })
}

pub(crate) fn notify_systemd_ready() -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixDatagram;
        let Some(socket_path) = std::env::var_os("NOTIFY_SOCKET") else {
            return Ok(false);
        };
        if socket_path.is_empty() {
            return Ok(false);
        }
        let sock = UnixDatagram::unbound()?;
        sock.send_to(b"READY=1\n", socket_path)?;
        Ok(true)
    }
    #[cfg(not(unix))]
    {
        Ok(false)
    }
}

pub(crate) async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
