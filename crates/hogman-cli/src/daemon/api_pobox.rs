//! Narrow PO Box send adapter (`ApiPoboxSender`) and live proxy-port lookup
//! (`ApiProxyPortLookup`) injected into the opt-in `<state_dir>/api/api.sock` server.
//!
//! Security boundary (`#5608` — compile-time `sk_owner` isolation):
//! - `daemon/api_server.rs` NEVER holds any keychain, vault, `ClientStore`, or `DaemonInner` handle.
//! - This tiny isolated adapter opens strictly [`HotKeychain`] (`open_hot_keychain`), which only
//!   has type-level access to the 4 hot device/daemon slots (master seed, device hybrid KEM,
//!   pen GMK, door hybrid KEM) to send ordinary device-signed DMs, `AgentResult`s, and
//!   non-pinned (`pinned = false`) shouts.
//! - ZERO code paths here can reach `sk_owner`, `sk_recovery`, or any Owner custody type.

#![forbid(unsafe_code)]
#![cfg_attr(not(unix), allow(dead_code))]

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Weak};

use tokio::sync::Mutex;

use hogman_dag::pobox::MailBody;
use hogman_dag::{Ed25519PublicKey, GroupId, derive_pen_transport_key};

use crate::ops::pobox::{
    RecipientTarget, SendDirectOutcome, SendShoutOutcome, load_or_hydrate_directory,
    send_agent_result, send_direct_message, send_shout,
};
use crate::ops::{
    load_master_seed_readonly, load_or_unwrap_verified_pen_gmk,
    sync_authority_state_from_registry_with_local, unix_now_secs,
};
use crate::registry_client::RegistryClient;
use crate::state::{ClientStore, HotKeychain, ValidatedAuthorityCache, open_hot_keychain};

use super::runtime::DaemonInner;
use super::wake_dispatch::WakeDispatcher;

pub(crate) type ApiBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Narrow, non-owner PO Box send interface given to `ApiServerState`.
pub(crate) trait ApiPoboxSender: Send + Sync {
    fn send_text_dm<'a>(
        &'a self,
        group_id: GroupId,
        target: RecipientTarget,
        text: String,
    ) -> ApiBoxFuture<'a, anyhow::Result<SendDirectOutcome>>;

    fn send_agent_result<'a>(
        &'a self,
        group_id: GroupId,
        recipient_device: Ed25519PublicKey,
        app: String,
        content_type: String,
        body: Vec<u8>,
    ) -> ApiBoxFuture<'a, anyhow::Result<SendDirectOutcome>>;

    fn send_shout<'a>(
        &'a self,
        group_id: GroupId,
        text: String,
    ) -> ApiBoxFuture<'a, anyhow::Result<SendShoutOutcome>>;
}

/// Narrow read-only proxy-port and active-slug lookup interface given to `ApiServerState`.
pub(crate) trait ApiProxyPortLookup: Send + Sync {
    fn active_proxy_ports(&self) -> ApiBoxFuture<'_, HashMap<GroupId, u16>>;

    /// Returns the set of `pen_slug`s currently shared by more than one active pen so
    /// unfiltered `/v1/events` can fail closed on slug-only allowlist collisions (`Sec P1-2`).
    fn colliding_pen_slugs(&self) -> ApiBoxFuture<'_, HashSet<String>> {
        Box::pin(async { HashSet::new() })
    }
}

/// Live [`ApiProxyPortLookup`] backed by a weak reference to [`DaemonInner`].
pub(crate) struct DaemonApiProxyPorts {
    inner: Weak<DaemonInner>,
}

impl DaemonApiProxyPorts {
    pub(crate) fn new(inner: Weak<DaemonInner>) -> Self {
        Self { inner }
    }
}

impl ApiProxyPortLookup for DaemonApiProxyPorts {
    fn active_proxy_ports(&self) -> ApiBoxFuture<'_, HashMap<GroupId, u16>> {
        Box::pin(async move {
            let Some(inner) = self.inner.upgrade() else {
                return HashMap::new();
            };
            inner.active_ports_map().await
        })
    }

    fn colliding_pen_slugs(&self) -> ApiBoxFuture<'_, HashSet<String>> {
        Box::pin(async move {
            let Some(inner) = self.inner.upgrade() else {
                return HashSet::new();
            };
            inner.colliding_active_pen_slugs().await
        })
    }
}

/// Production [`ApiPoboxSender`] reading ONLY device transport key (`sk_device`) and pen `GMK`.
///
/// Never accesses `sk_owner`, `sk_recovery`, or pinned-shout signing.
pub(crate) struct DaemonApiPoboxSender {
    state_dir: PathBuf,
    store_lock: Arc<Mutex<()>>,
    authority_cache: Arc<ValidatedAuthorityCache>,
    wake_dispatcher: Arc<WakeDispatcher>,
    allow_insecure_http: bool,
}

impl DaemonApiPoboxSender {
    pub(crate) fn new(
        state_dir: PathBuf,
        store_lock: Arc<Mutex<()>>,
        authority_cache: Arc<ValidatedAuthorityCache>,
        wake_dispatcher: Arc<WakeDispatcher>,
        allow_insecure_http: bool,
    ) -> Self {
        Self {
            state_dir,
            store_lock,
            authority_cache,
            wake_dispatcher,
            allow_insecure_http,
        }
    }

    async fn prepare_device_context(
        &self,
        group_id: GroupId,
    ) -> anyhow::Result<(
        ClientStore,
        HotKeychain,
        RegistryClient,
        hogman_dag::Ed25519SecretKey,
        Option<hogman_dag::AuthorityState>,
    )> {
        let _guard = self.store_lock.lock().await;
        let state_dir = self.state_dir.clone();
        let allow_insecure_http = self.allow_insecure_http;
        let authority_cache = Arc::clone(&self.authority_cache);
        tokio::task::spawn_blocking(move || {
            let store = ClientStore::open(state_dir.clone())?;
            let rec = store
                .get_pen(&group_id)
                .ok_or_else(|| anyhow::anyhow!("pen {} not found", group_id.to_hex()))?
                .clone();
            let local_state = authority_cache
                .get_or_load_readonly(&store, &rec)
                .ok()
                .flatten()
                .map(|arc| (*arc).clone());
            let keychain = open_hot_keychain(&state_dir)?;
            let master_seed = load_master_seed_readonly(&keychain)?;
            let sk_device = derive_pen_transport_key(&master_seed, &group_id);
            let client = RegistryClient::for_state_dir(
                store.root_dir(),
                rec.registry_url,
                allow_insecure_http,
            )?;
            Ok((store, keychain, client, sk_device, local_state))
        })
        .await
        .map_err(|err| anyhow::anyhow!("api pobox context task panicked: {err}"))?
    }
}

impl ApiPoboxSender for DaemonApiPoboxSender {
    fn send_text_dm<'a>(
        &'a self,
        group_id: GroupId,
        target: RecipientTarget,
        text: String,
    ) -> ApiBoxFuture<'a, anyhow::Result<SendDirectOutcome>> {
        Box::pin(async move {
            let (mut store, keychain, client, sk_device, local_state) =
                self.prepare_device_context(group_id).await?;
            let (state, _meta) = sync_authority_state_from_registry_with_local(
                &mut store,
                &client,
                &sk_device,
                &group_id,
                local_state,
            )
            .await?;
            let _gmk =
                load_or_unwrap_verified_pen_gmk(&mut store, &keychain, &client, &sk_device, &state)
                    .await?;
            let dir =
                load_or_hydrate_directory(&store, &keychain, &state, Some(&client), &sk_device)
                    .await?;
            let outcome = send_direct_message(
                &client,
                &sk_device,
                &state,
                &dir,
                target,
                MailBody::TextMessage(text),
                unix_now_secs(),
            )
            .await?;
            if !outcome.accepted_devices.is_empty() {
                self.wake_dispatcher
                    .notify(group_id, &outcome.accepted_devices);
            }
            Ok(outcome)
        })
    }

    fn send_agent_result<'a>(
        &'a self,
        group_id: GroupId,
        recipient_device: Ed25519PublicKey,
        app: String,
        content_type: String,
        body: Vec<u8>,
    ) -> ApiBoxFuture<'a, anyhow::Result<SendDirectOutcome>> {
        Box::pin(async move {
            let (mut store, _keychain, client, sk_device, local_state) =
                self.prepare_device_context(group_id).await?;
            let (state, _meta) = sync_authority_state_from_registry_with_local(
                &mut store,
                &client,
                &sk_device,
                &group_id,
                local_state,
            )
            .await?;
            let outcome = send_agent_result(
                &client,
                &sk_device,
                &state,
                recipient_device,
                &app,
                &content_type,
                &body,
                unix_now_secs(),
            )
            .await?;
            if !outcome.accepted_devices.is_empty() {
                self.wake_dispatcher
                    .notify(group_id, &outcome.accepted_devices);
            }
            Ok(outcome)
        })
    }

    fn send_shout<'a>(
        &'a self,
        group_id: GroupId,
        text: String,
    ) -> ApiBoxFuture<'a, anyhow::Result<SendShoutOutcome>> {
        Box::pin(async move {
            let (mut store, keychain, client, sk_device, local_state) =
                self.prepare_device_context(group_id).await?;
            let (state, _meta) = sync_authority_state_from_registry_with_local(
                &mut store,
                &client,
                &sk_device,
                &group_id,
                local_state,
            )
            .await?;
            let gmk =
                load_or_unwrap_verified_pen_gmk(&mut store, &keychain, &client, &sk_device, &state)
                    .await?;
            // Hardcoded `pinned = false`: pinned shouts are Owner-only and forbidden over api.sock.
            send_shout(&client, &sk_device, &state, &gmk, &text, false, unix_now_secs()).await
        })
    }
}
