//! Hogman V2.0 strictly VPN-free mobile runtime (`hogman-mobile`).
//!
//! Architecture (Hogman V2 Blueprint Section 3, 4.1.3, 4.2.1, 4.3.4, 5):
//! - Capped Tokio multi-thread runtime (`2..=4` worker threads, 1 MiB stacks)
//!   matching Gate 1's `6.84 MiB` mobile memory profile, installing
//!   `rustls::crypto::aws_lc_rs::default_provider()`.
//! - Manages active pen and Sub-Pen scopes `(pen_slug, subpen_slug_opt)` over
//!   lazy per-active-pen `hogman-net` `ManagedPenEndpoint`s (`tls-aws-lc-rs`,
//!   V3 relay pinning, zero public `n0` leakage, `portmapper` disabled).
//! - Allocates one loopback blind `CONNECT` SNI-pinning proxy listener
//!   (`127.0.0.1:<port>`) per `(pen_id, subpen_id)` scope for iOS 17+
//!   `WKWebsiteDataStore(forIdentifier:)` and Android `MULTI_PROFILE` isolation.
//! - Same-port foreground resume (`on_foreground`): re-binds each active scope
//!   on its exact previous loopback port first (`rebound_same_port = true`),
//!   falling back to a fresh ephemeral port (`requires_webview_recreate = true`)
//!   if unclaimable, and triggers `iroh` `network_change()` across all active pens.
//! - Android serialized pen-switch helper (`switch_active_pen`): closes Pen A's
//!   loopback port and awaits full teardown before exposing Pen B's port.
//! - Quarantined remote-kick / Sub-Pen-kick transition (`on_revoked`): tears
//!   down affected loopback listener(s), explicitly zeroizes in-memory `GMK`,
//!   and fires the registered kick callback so Swift/Kotlin destroys live
//!   WebViews and purges `WKWebsiteDataStore` / `Profile` caches while
//!   preserving the pen identity keypair and `pk_recovery` pin until explicit
//!   user deletion.

use std::fmt;
use std::sync::mpsc;
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::thread::{self, JoinHandle as StdJoinHandle};
use std::time::Duration;

use hogman_dag::{AuthorityState, CheckpointBlob, GroupId, SignedLogEntry};
use hogman_net::endpoint::{PenEndpointManager, RevocationVerifier};
use hogman_net::ensure_crypto_provider;
use tokio::runtime::{Builder as TokioRuntimeBuilder, Runtime as TokioRuntime};
use tokio::sync::Mutex as AsyncMutex;

use crate::proxy::ScopeUpstreamDialer;
use crate::{MobileError, Result};

mod events;
mod storage;
mod sync;
mod transport;
mod types;

#[cfg(test)]
mod tests;

pub use types::{
    AuthorityLogSyncer, AuthoritySyncBatch, AuthorityUpdateOutcome, DEFAULT_RELAY_QUIC_PORT,
    DEFAULT_WORKER_THREADS, ForegroundResumeReport, MAX_SCOPE_ID_LEN, MAX_WORKER_THREADS,
    MIN_WORKER_THREADS, MobileEvent, MobileEventListener, MobileRuntimeConfig, PenGenesisPin,
    PenIdentitySnapshot, PenSwitchResult, PreservedPenIdentity, QuarantineReport, RuntimeSnapshot,
    ScopeForegroundStatus, ScopeSnapshot, ScopeStartConfig, ShareRouteConfig,
};

use events::ListenerHub;
use storage::RuntimeState;
use sync::MobileRevocationVerifier;

struct RuntimeInner {
    worker_threads: usize,
    endpoints: Arc<PenEndpointManager>,
    state: StdMutex<RuntimeState>,
    lifecycle_lock: AsyncMutex<()>,
    event_hub: ListenerHub,
    bg_event_tx: StdMutex<Option<mpsc::Sender<MobileEvent>>>,
    authority_syncer: StdRwLock<Option<Arc<dyn AuthorityLogSyncer>>>,
}

impl fmt::Debug for RuntimeInner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeInner")
            .field("worker_threads", &self.worker_threads)
            .field("endpoints", &self.endpoints)
            .finish()
    }
}

impl RuntimeInner {
    fn emit(&self, event: &MobileEvent) {
        self.event_hub.emit(event);
    }

    fn emit_all(&self, events: &[MobileEvent]) {
        self.event_hub.emit_all(events);
    }

    fn dispatch_background_events(&self, events: Vec<MobileEvent>) {
        if events.is_empty() {
            return;
        }
        let guard = self
            .bg_event_tx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(tx) = guard.as_ref() {
            for ev in events {
                if tx.send(ev).is_err() {
                    break;
                }
            }
        }
    }

    fn set_event_listener(&self, listener: Option<Arc<dyn MobileEventListener>>) {
        self.event_hub.set_and_drain(listener);
    }
}

/// Top-level VPN-free Hogman V2 mobile runtime owning a capped Tokio thread pool,
/// lazy per-active-pen `iroh` endpoints, and per-`(pen_id, subpen_id)` loopback
/// blind `CONNECT` SNI-pinning proxies.
pub struct MobileRuntime {
    rt: Option<TokioRuntime>,
    inner: Arc<RuntimeInner>,
    event_thread: Option<StdJoinHandle<()>>,
}

impl fmt::Debug for MobileRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MobileRuntime")
            .field("worker_threads", &self.inner.worker_threads)
            .field("active_pens", &self.inner.endpoints.active_pen_ids().len())
            .finish()
    }
}

impl Drop for MobileRuntime {
    fn drop(&mut self) {
        // 1. Clear listener and block until all in-flight C callbacks return completely
        //    (while `self.rt` is still alive so re-entrant FFI calls finish cleanly).
        self.inner.set_event_listener(None);

        // 2. Tear down all loopback proxies, endpoints, and Tokio worker tasks so no
        //    background monitors can emit additional events.
        if let Some(rt) = self.rt.take() {
            if tokio::runtime::Handle::try_current().is_ok() {
                self.inner.cancel_all_proxies_sync();
                rt.shutdown_background();
            } else {
                let inner = Arc::clone(&self.inner);
                rt.block_on(async move {
                    let _ = tokio::time::timeout(Duration::from_secs(5), inner.shutdown_all()).await;
                });
                rt.shutdown_timeout(Duration::from_secs(2));
            }
        }

        // 3. Close the background event queue and join the dedicated dispatcher thread.
        {
            let mut tx_guard = self
                .inner
                .bg_event_tx
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let _ = tx_guard.take();
        }
        if let Some(jh) = self.event_thread.take()
            && jh.thread().id() != thread::current().id()
        {
            let _ = jh.join();
        }
    }
}

impl MobileRuntime {
    /// Creates a new capped-thread mobile runtime and installs the `aws-lc-rs`
    /// `rustls` crypto provider.
    pub fn new(config: MobileRuntimeConfig) -> Result<Self> {
        config.validate()?;
        ensure_crypto_provider();

        let rt = TokioRuntimeBuilder::new_multi_thread()
            .worker_threads(config.worker_threads)
            .max_blocking_threads(4)
            .thread_stack_size(1024 * 1024)
            .thread_name("hogman-mobile")
            .enable_all()
            .build()
            .map_err(|err| MobileError::Runtime(format!("failed to build Tokio runtime: {err}")))?;

        let (event_tx, event_rx) = mpsc::channel::<MobileEvent>();
        let inner = Arc::new(RuntimeInner {
            worker_threads: config.worker_threads,
            endpoints: Arc::new(PenEndpointManager::new()),
            state: StdMutex::new(RuntimeState::default()),
            lifecycle_lock: AsyncMutex::new(()),
            event_hub: ListenerHub::default(),
            bg_event_tx: StdMutex::new(Some(event_tx)),
            authority_syncer: StdRwLock::new(None),
        });

        let dispatcher_inner = Arc::downgrade(&inner);
        let event_thread = thread::Builder::new()
            .name("hogman-mobile-events".to_owned())
            .stack_size(1024 * 1024)
            .spawn(move || {
                while let Ok(event) = event_rx.recv() {
                    let Some(inner) = dispatcher_inner.upgrade() else {
                        break;
                    };
                    inner.emit(&event);
                }
            })
            .map_err(|err| {
                MobileError::Runtime(format!(
                    "failed to spawn mobile event dispatcher thread: {err}"
                ))
            })?;

        Ok(Self {
            rt: Some(rt),
            inner,
            event_thread: Some(event_thread),
        })
    }

    fn runtime_handle(&self) -> Result<&tokio::runtime::Handle> {
        self.rt
            .as_ref()
            .map(TokioRuntime::handle)
            .ok_or_else(|| MobileError::Runtime("mobile runtime already shut down".into()))
    }

    /// Registers (or clears when `None`) the lifecycle and quarantine event listener,
    /// blocking until all in-flight invocations of any previous listener have returned.
    pub fn register_event_listener(&self, listener: Option<Arc<dyn MobileEventListener>>) {
        self.inner.set_event_listener(listener);
    }

    /// Registers (or clears when `None`) the optional Layer-0 authority log
    /// syncer invoked by `MobileRevocationVerifier` after a relay `Access::Deny`.
    pub fn set_authority_syncer(&self, syncer: Option<Arc<dyn AuthorityLogSyncer>>) {
        self.inner.set_authority_syncer(syncer);
    }

    /// Pins a pen's expected Genesis root `(genesis_hash, pk_owner, min_owner_epoch)`.
    ///
    /// Enforced whenever Layer-0 [`AuthorityState`] is loaded, updated, or synced.
    pub fn set_pen_genesis_pin(&self, pen_id: GroupId, pin: PenGenesisPin) -> Result<()> {
        self.inner.set_pen_genesis_pin(pen_id, pin)
    }

    /// Returns the active [`PenGenesisPin`] recorded for `pen_id`, if any.
    pub fn pen_genesis_pin(&self, pen_id: &GroupId) -> Option<PenGenesisPin> {
        self.inner.pen_genesis_pin(pen_id)
    }

    /// Installs or monotonically updates a pen's verified Layer-0 [`AuthorityState`],
    /// enforcing any pinned [`PenGenesisPin`] (`verify_genesis_pin` + `min_owner_epoch`).
    pub fn set_pen_authority_state(
        &self,
        pen_id: GroupId,
        state: AuthorityState,
    ) -> Result<AuthorityUpdateOutcome> {
        self.inner.set_pen_authority_state(pen_id, state)
    }

    /// Applies and cryptographically verifies a single signed Layer-0 authority
    /// log entry against `pen_id`'s [`AuthorityState`] and [`PenGenesisPin`].
    pub fn apply_pen_authority_entry(
        &self,
        pen_id: GroupId,
        entry: SignedLogEntry,
        checkpoint_blob: Option<CheckpointBlob>,
    ) -> Result<AuthorityUpdateOutcome> {
        self.inner.apply_pen_authority_batch(
            pen_id,
            AuthoritySyncBatch::Entries(vec![(entry, checkpoint_blob)]),
        )
    }

    /// Applies and cryptographically verifies a batch of Layer-0 entries or a
    /// cold-start spine+checkpoint bundle against `pen_id`'s [`AuthorityState`]
    /// and [`PenGenesisPin`].
    pub fn apply_pen_authority_batch(
        &self,
        pen_id: GroupId,
        batch: AuthoritySyncBatch,
    ) -> Result<AuthorityUpdateOutcome> {
        self.inner.apply_pen_authority_batch(pen_id, batch)
    }

    /// Returns a clone of the pen's locally verified Layer-0 [`AuthorityState`], if loaded.
    pub fn pen_authority_state(&self, pen_id: &GroupId) -> Option<AuthorityState> {
        self.inner.pen_authority_state(pen_id)
    }

    /// Returns the Layer-0 [`RevocationVerifier`] wired into every active pen endpoint.
    pub fn revocation_verifier(&self) -> Arc<dyn RevocationVerifier> {
        Arc::new(MobileRevocationVerifier {
            runtime: Arc::downgrade(&self.inner),
        })
    }

    /// Returns `true` if the runtime is currently marked backgrounded.
    pub fn is_backgrounded(&self) -> bool {
        self.inner.is_backgrounded()
    }

    /// Synchronously starts a scope on the mobile runtime, returning `(scope_id, loopback_port)`.
    pub fn start_scope(&self, config: ScopeStartConfig) -> Result<(String, u16)> {
        let rt = self
            .rt
            .as_ref()
            .ok_or_else(|| MobileError::Runtime("mobile runtime already shut down".into()))?;
        let inner = Arc::clone(&self.inner);
        let (res, events) = rt.block_on(async move { inner.start_scope(config, None).await })?;
        self.inner.emit_all(&events);
        Ok(res)
    }

    /// Asynchronously starts a scope on the mobile runtime's capped Tokio pool.
    pub async fn start_scope_async(&self, config: ScopeStartConfig) -> Result<(String, u16)> {
        let handle = self.runtime_handle()?.clone();
        let inner = Arc::clone(&self.inner);
        let (res, events) = handle
            .spawn(async move { inner.start_scope(config, None).await })
            .await
            .map_err(|err| MobileError::Runtime(format!("start_scope task failed: {err}")))??;
        self.inner.emit_all(&events);
        Ok(res)
    }

    /// Starts a scope using a caller-provided [`ScopeUpstreamDialer`] (used for
    /// loopback TLS integration tests and custom transport wiring).
    pub async fn start_scope_with_dialer_async(
        &self,
        config: ScopeStartConfig,
        dialer: Arc<dyn ScopeUpstreamDialer>,
    ) -> Result<(String, u16)> {
        let handle = self.runtime_handle()?.clone();
        let inner = Arc::clone(&self.inner);
        let (res, events) = handle
            .spawn(async move { inner.start_scope(config, Some(dialer)).await })
            .await
            .map_err(|err| MobileError::Runtime(format!("start_scope task failed: {err}")))??;
        self.inner.emit_all(&events);
        Ok(res)
    }

    /// Synchronously stops a scope and waits for its loopback listener to close.
    pub fn stop_scope(&self, scope_id: &str) -> Result<u16> {
        let rt = self
            .rt
            .as_ref()
            .ok_or_else(|| MobileError::Runtime("mobile runtime already shut down".into()))?;
        let inner = Arc::clone(&self.inner);
        let id = scope_id.to_owned();
        let (port, events) = rt.block_on(async move { inner.stop_scope(&id).await })?;
        self.inner.emit_all(&events);
        Ok(port)
    }

    /// Asynchronously stops a scope on the mobile runtime's capped Tokio pool.
    pub async fn stop_scope_async(&self, scope_id: &str) -> Result<u16> {
        let handle = self.runtime_handle()?.clone();
        let inner = Arc::clone(&self.inner);
        let id = scope_id.to_owned();
        let (port, events) = handle
            .spawn(async move { inner.stop_scope(&id).await })
            .await
            .map_err(|err| MobileError::Runtime(format!("stop_scope task failed: {err}")))??;
        self.inner.emit_all(&events);
        Ok(port)
    }

    /// Synchronously releases active loopback listeners when entering background
    /// while preserving bound port numbers for same-port foreground re-bind.
    pub fn on_background(&self) -> Result<usize> {
        let rt = self
            .rt
            .as_ref()
            .ok_or_else(|| MobileError::Runtime("mobile runtime already shut down".into()))?;
        let inner = Arc::clone(&self.inner);
        Ok(rt.block_on(async move { inner.on_background().await }))
    }

    /// Asynchronously releases active loopback listeners when entering background.
    pub async fn on_background_async(&self) -> Result<usize> {
        let handle = self.runtime_handle()?.clone();
        let inner = Arc::clone(&self.inner);
        handle
            .spawn(async move { inner.on_background().await })
            .await
            .map_err(|err| MobileError::Runtime(format!("on_background task failed: {err}")))
    }

    /// Synchronously handles foreground resume (`sceneWillEnterForeground`):
    /// attempts same-port re-bind for every active scope and triggers `iroh`
    /// `network_change()` on all active pen endpoints.
    pub fn on_foreground(&self) -> Result<ForegroundResumeReport> {
        let rt = self
            .rt
            .as_ref()
            .ok_or_else(|| MobileError::Runtime("mobile runtime already shut down".into()))?;
        let inner = Arc::clone(&self.inner);
        let (report, events) = rt.block_on(async move { inner.on_foreground().await })?;
        self.inner.emit_all(&events);
        Ok(report)
    }

    /// Asynchronously handles foreground resume on the mobile runtime's Tokio pool.
    pub async fn on_foreground_async(&self) -> Result<ForegroundResumeReport> {
        let handle = self.runtime_handle()?.clone();
        let inner = Arc::clone(&self.inner);
        let (report, events) = handle
            .spawn(async move { inner.on_foreground().await })
            .await
            .map_err(|err| MobileError::Runtime(format!("on_foreground task failed: {err}")))??;
        self.inner.emit_all(&events);
        Ok(report)
    }

    /// Synchronously performs Android's serialized pen switch: stops Pen A's
    /// loopback port and awaits teardown before binding and exposing Pen B's port.
    pub fn switch_active_pen(
        &self,
        from_scope_id: Option<&str>,
        to_config: ScopeStartConfig,
    ) -> Result<PenSwitchResult> {
        let rt = self
            .rt
            .as_ref()
            .ok_or_else(|| MobileError::Runtime("mobile runtime already shut down".into()))?;
        let inner = Arc::clone(&self.inner);
        let from_owned = from_scope_id.map(str::to_owned);
        let (res, events) = rt.block_on(async move {
            inner
                .switch_active_pen(from_owned.as_deref(), to_config, None)
                .await
        });
        self.inner.emit_all(&events);
        res
    }

    /// Asynchronously performs Android's serialized pen switch with an optional custom dialer.
    pub async fn switch_active_pen_with_dialer_async(
        &self,
        from_scope_id: Option<&str>,
        to_config: ScopeStartConfig,
        dialer: Option<Arc<dyn ScopeUpstreamDialer>>,
    ) -> Result<PenSwitchResult> {
        let handle = self.runtime_handle()?.clone();
        let inner = Arc::clone(&self.inner);
        let from_owned = from_scope_id.map(str::to_owned);
        let (res, events) = handle
            .spawn(async move {
                inner
                    .switch_active_pen(from_owned.as_deref(), to_config, dialer)
                    .await
            })
            .await
            .map_err(|err| MobileError::Runtime(format!("switch_active_pen task failed: {err}")))?;
        self.inner.emit_all(&events);
        res
    }

    /// Synchronously transitions a scope (or entire pen for a root-pen scope) into
    /// Quarantined state on remote kick / Sub-Pen kick: immediately tears down
    /// loopback listeners, zeroizes in-memory `GMK`, fires the kick callback, and
    /// preserves the pen identity keypair + `pk_recovery` pin.
    pub fn on_revoked(&self, scope_id: &str, reason: impl Into<String>) -> Result<QuarantineReport> {
        let rt = self
            .rt
            .as_ref()
            .ok_or_else(|| MobileError::Runtime("mobile runtime already shut down".into()))?;
        let inner = Arc::clone(&self.inner);
        let id = scope_id.to_owned();
        let reason = reason.into();
        let (report, events) = rt.block_on(async move { inner.on_revoked(&id, reason).await })?;
        self.inner.emit_all(&events);
        Ok(report)
    }

    /// Asynchronously transitions a scope into Quarantined state.
    pub async fn on_revoked_async(
        &self,
        scope_id: &str,
        reason: impl Into<String>,
    ) -> Result<QuarantineReport> {
        let handle = self.runtime_handle()?.clone();
        let inner = Arc::clone(&self.inner);
        let id = scope_id.to_owned();
        let reason = reason.into();
        let (report, events) = handle
            .spawn(async move { inner.on_revoked(&id, reason).await })
            .await
            .map_err(|err| MobileError::Runtime(format!("on_revoked task failed: {err}")))??;
        self.inner.emit_all(&events);
        Ok(report)
    }

    /// Synchronously quarantines an entire pen by `pen_id` (even when no root-pen
    /// scope is active or only Sub-Pen scopes exist), zeroizing in-memory `GMK`s,
    /// shutting down all loopback proxies and the pen's `iroh` endpoint, firing
    /// quarantine callbacks, and preserving the pen identity + `pk_recovery` pin.
    pub fn on_revoked_pen(
        &self,
        pen_id: GroupId,
        reason: impl Into<String>,
    ) -> Result<QuarantineReport> {
        let rt = self
            .rt
            .as_ref()
            .ok_or_else(|| MobileError::Runtime("mobile runtime already shut down".into()))?;
        let inner = Arc::clone(&self.inner);
        let reason = reason.into();
        let (report, events) =
            rt.block_on(async move { inner.on_revoked_pen(pen_id, reason).await })?;
        self.inner.emit_all(&events);
        Ok(report)
    }

    /// Asynchronously quarantines an entire pen by `pen_id`.
    pub async fn on_revoked_pen_async(
        &self,
        pen_id: GroupId,
        reason: impl Into<String>,
    ) -> Result<QuarantineReport> {
        let handle = self.runtime_handle()?.clone();
        let inner = Arc::clone(&self.inner);
        let reason = reason.into();
        let (report, events) = handle
            .spawn(async move { inner.on_revoked_pen(pen_id, reason).await })
            .await
            .map_err(|err| MobileError::Runtime(format!("on_revoked_pen task failed: {err}")))??;
        self.inner.emit_all(&events);
        Ok(report)
    }

    /// Explicitly deletes a pen's preserved identity keypair and `pk_recovery` pin.
    pub fn delete_pen_identity(&self, pen_id: GroupId) -> Result<bool> {
        let rt = self
            .rt
            .as_ref()
            .ok_or_else(|| MobileError::Runtime("mobile runtime already shut down".into()))?;
        let inner = Arc::clone(&self.inner);
        Ok(rt.block_on(async move { inner.delete_pen_identity(pen_id).await }))
    }

    /// Asynchronously deletes a pen's preserved identity keypair and `pk_recovery` pin.
    pub async fn delete_pen_identity_async(&self, pen_id: GroupId) -> Result<bool> {
        let handle = self.runtime_handle()?.clone();
        let inner = Arc::clone(&self.inner);
        handle
            .spawn(async move { inner.delete_pen_identity(pen_id).await })
            .await
            .map_err(|err| MobileError::Runtime(format!("delete_pen_identity task failed: {err}")))
    }

    /// Returns the currently bound loopback port for an active non-quarantined scope.
    pub fn get_scope_port(&self, scope_id: &str) -> Result<u16> {
        self.inner.get_scope_port(scope_id)
    }

    /// Returns the preserved identity metadata (public keys only) for `pen_id`, if present.
    pub fn preserved_identity(&self, pen_id: &GroupId) -> Option<PenIdentitySnapshot> {
        self.inner.preserved_identity_snapshot(pen_id)
    }

    /// Returns a complete non-secret snapshot of active/quarantined scopes and preserved identities.
    pub fn snapshot(&self) -> RuntimeSnapshot {
        self.inner.snapshot()
    }

    /// Returns the active `PenEndpointManager` handle (for local-LAN / integration inspection).
    pub fn endpoint_manager(&self) -> &Arc<PenEndpointManager> {
        &self.inner.endpoints
    }

    /// Cleanly shuts down all active loopback listeners and pen endpoints asynchronously.
    pub async fn shutdown_async(&self) -> Result<()> {
        let handle = self.runtime_handle()?.clone();
        let inner = Arc::clone(&self.inner);
        handle
            .spawn(async move { inner.shutdown_all().await })
            .await
            .map_err(|err| MobileError::Runtime(format!("shutdown task failed: {err}")))
    }
}
