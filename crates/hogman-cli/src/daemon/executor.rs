//! Production [`AdminActionExecutor`] implementation wired to [`crate::ops`]
//! and [`DaemonRuntime`] (or standalone `hogman admin` mode).

use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use tokio::sync::Mutex;

use crate::admin_ui::{
    ActionFuture, AddShareActionRequest, AdminActionError, AdminActionExecutor,
    AdminActionPromptInput, AdminUiServer, ApproveInviteActionRequest, CreateInviteActionRequest,
    CreateInviteActionResponse, CreateSubpenActionRequest, IssueCertGrantActionRequest,
    OwnerMutationKind, OwnerMutationRequest, PreparedAdminPrompt, RemoveShareActionRequest,
    SyncPenActionRequest,
};
use crate::ops;
use crate::state::{ClientStore, LocalFileKeychain};

use super::prompt_prep::prepare_live_action_prompt;
use super::runtime::DaemonRuntime;
use super::snapshots::build_admin_dashboard_snapshot;

/// Default invite TTL when omitted by the Admin UI client (24 hours).
pub(super) const DEFAULT_ADMIN_INVITE_TTL_SECS: u64 = 86_400;

/// Default ACME `CertGrant` TTL in days when omitted by the Admin UI client (30 days).
pub(super) const DEFAULT_ADMIN_GRANT_TTL_DAYS: u64 = 30;

/// Live [`AdminActionExecutor`] executing real Layer-0 and out-of-log directory
/// operations via [`crate::ops`] and refreshing live daemon/Admin UI snapshots.
pub struct LiveAdminActionExecutor {
    state_dir: PathBuf,
    allow_insecure_http: bool,
    store_lock: Arc<Mutex<()>>,
    daemon: Option<Arc<DaemonRuntime>>,
    standalone_admin_ui: RwLock<Option<Arc<AdminUiServer>>>,
}

impl fmt::Debug for LiveAdminActionExecutor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveAdminActionExecutor")
            .field("state_dir", &self.state_dir)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("daemon_attached", &self.daemon.is_some())
            .finish()
    }
}

impl LiveAdminActionExecutor {
    /// Creates an executor backed by a running [`DaemonRuntime`] (`hogman daemon --admin`).
    pub fn for_daemon(
        state_dir: PathBuf,
        allow_insecure_http: bool,
        daemon: Arc<DaemonRuntime>,
    ) -> Self {
        let store_lock = daemon.store_lock();
        Self {
            state_dir,
            allow_insecure_http,
            store_lock,
            daemon: Some(daemon),
            standalone_admin_ui: RwLock::new(None),
        }
    }

    /// Creates a standalone executor for `hogman admin` (without a background proxy daemon).
    pub fn standalone(state_dir: PathBuf, allow_insecure_http: bool) -> Self {
        Self {
            state_dir,
            allow_insecure_http,
            store_lock: Arc::new(Mutex::new(())),
            daemon: None,
            standalone_admin_ui: RwLock::new(None),
        }
    }

    /// Attaches the standalone [`AdminUiServer`] so every completed action pushes a
    /// live refreshed [`crate::admin_ui::AdminDashboardSnapshot`] over WebSocket.
    pub fn attach_admin_ui(&self, server: Arc<AdminUiServer>) {
        *self
            .standalone_admin_ui
            .write()
            .expect("standalone_admin_ui lock poisoned") = Some(server);
    }

    async fn refresh_live_state(&self) {
        if let Some(ref daemon) = self.daemon {
            let _ = daemon.refresh_from_store().await;
            return;
        }
        let srv_opt = self
            .standalone_admin_ui
            .read()
            .expect("standalone_admin_ui lock poisoned")
            .clone();
        if let Some(srv) = srv_opt {
            let snap = {
                let _guard = self.store_lock.lock().await;
                ClientStore::open(self.state_dir.clone())
                    .ok()
                    .map(|mut store| build_admin_dashboard_snapshot(&mut store, &HashMap::new()))
            };
            if let Some(snapshot) = snap {
                srv.update_snapshot(snapshot).await;
            }
        }
    }
}

pub(super) fn map_ops_err(err: anyhow::Error) -> AdminActionError {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("not found") {
        AdminActionError::NotFound(msg)
    } else if lower.contains("conflict")
        || lower.contains("409")
        || lower.contains("already taken")
    {
        AdminActionError::Conflict(msg)
    } else if lower.contains("invalid")
        || lower.contains("must be")
        || lower.contains("required")
        || lower.contains("not an active")
        || lower.contains("already an active")
        || lower.contains("previously revoked")
        || lower.contains("changed during confirmation")
        || lower.contains("quarantined")
        || lower.contains("frozen")
        || lower.contains("cannot override")
        || lower.contains("expired")
        || lower.contains("mismatch")
    {
        AdminActionError::BadRequest(msg)
    } else {
        AdminActionError::Internal(msg)
    }
}

pub(super) fn parse_grant_subpen_admin_target(
    target: &str,
) -> Result<(String, String), AdminActionError> {
    let trimmed = target.trim();
    if trimmed.starts_with('{') {
        #[derive(serde::Deserialize)]
        struct TargetObj {
            #[serde(alias = "subpen_slug")]
            subpen: String,
            #[serde(alias = "admin_device", alias = "device_pubkey")]
            device: String,
        }
        let parsed: TargetObj = serde_json::from_str(trimmed).map_err(|_| {
            AdminActionError::BadRequest(
                "GrantSubPenAdmin target must be '<subpen_slug>:<device_pubkey_hex>' or JSON {\"subpen\":\"...\",\"device\":\"...\"}"
                    .to_owned(),
            )
        })?;
        return Ok((parsed.subpen, parsed.device));
    }
    if let Some((sp, dev)) = trimmed.split_once(':') {
        let sp = sp.trim();
        let dev = dev.trim();
        if !sp.is_empty() && !dev.is_empty() {
            return Ok((sp.to_owned(), dev.to_owned()));
        }
    }
    Err(AdminActionError::BadRequest(
        "GrantSubPenAdmin target must be '<subpen_slug>:<device_pubkey_hex>'".to_owned(),
    ))
}

impl AdminActionExecutor for LiveAdminActionExecutor {
    fn prepare_action_prompt<'a>(
        &'a self,
        input: AdminActionPromptInput<'a>,
    ) -> ActionFuture<'a, PreparedAdminPrompt> {
        Box::pin(async move {
            prepare_live_action_prompt(
                &self.state_dir,
                self.allow_insecure_http,
                &self.store_lock,
                input,
            )
            .await
        })
    }

    fn create_invite(
        &self,
        req: CreateInviteActionRequest,
    ) -> ActionFuture<'_, CreateInviteActionResponse> {
        Box::pin(async move {
            let outcome = {
                let _guard = self.store_lock.lock().await;
                let mut store =
                    ClientStore::open(self.state_dir.clone()).map_err(|e| map_ops_err(e.into()))?;
                let keychain = LocalFileKeychain::open(self.state_dir.join("keys"))
                    .map_err(|e| map_ops_err(e.into()))?;
                ops::create_invite(
                    &mut store,
                    &keychain,
                    &req.pen,
                    req.for_handle
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    req.ttl_secs.unwrap_or(DEFAULT_ADMIN_INVITE_TTL_SECS),
                    req.offline.unwrap_or(false),
                    self.allow_insecure_http,
                )
                .await
                .map_err(map_ops_err)?
            };
            self.refresh_live_state().await;
            // Strictly omit submit_token, bind_key, fetch_token, and invite_meta_key.
            Ok(CreateInviteActionResponse {
                group_id: outcome.group_id.to_hex(),
                genesis_hash: outcome.genesis_hash.to_hex(),
                pk_owner: outcome.pk_owner.to_hex(),
                invite_id: outcome.invite_id.to_hex(),
                expires_at_unix: outcome.expires_at_unix,
                pinned_handle: outcome.pinned_handle,
                invite_token_oob: (*outcome.invite_token_oob).clone(),
                registry_synced: outcome.registry_synced,
            })
        })
    }

    fn approve_invite(
        &self,
        req: ApproveInviteActionRequest,
    ) -> ActionFuture<'_, serde_json::Value> {
        Box::pin(async move {
            let pinned_hex = req.pinned_device_pubkey_hex.as_deref().ok_or_else(|| {
                AdminActionError::BadRequest(
                    "invite approval requires server-verified prepared device pubkey".to_owned(),
                )
            })?;
            let pinned_pk = hogman_dag::Ed25519PublicKey::from_hex(pinned_hex)
                .map_err(|e| AdminActionError::BadRequest(e.to_string()))?;
            let outcome = {
                let _guard = self.store_lock.lock().await;
                let mut store =
                    ClientStore::open(self.state_dir.clone()).map_err(|e| map_ops_err(e.into()))?;
                let keychain = LocalFileKeychain::open(self.state_dir.join("keys"))
                    .map_err(|e| map_ops_err(e.into()))?;
                let prepared = ops::prepare_approve_invite(
                    &mut store,
                    &keychain,
                    &req.pen,
                    &req.invite_id,
                    req.override_handle
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    req.downgrade_to_personal,
                    self.allow_insecure_http,
                )
                .await
                .map_err(map_ops_err)?;
                if prepared.submitter_device_pubkey != pinned_pk {
                    return Err(AdminActionError::BadRequest(format!(
                        "pending invite submission device_pubkey changed during confirmation (expected {}, got {})",
                        pinned_pk.to_hex(),
                        prepared.submitter_device_pubkey.to_hex()
                    )));
                }
                // #4416: Admin UI MUST NEVER populate local `auto_renew_grants`!
                ops::commit_approve_invite_with_options(
                    &mut store,
                    &keychain,
                    &prepared,
                    &ops::ApproveCommitOptions {
                        add_to_subpens: Vec::new(),
                        no_auto_renew: true,
                    },
                    self.allow_insecure_http,
                )
                .await
                .map_err(map_ops_err)?
            };
            self.refresh_live_state().await;
            serde_json::to_value(outcome).map_err(|e| AdminActionError::Internal(e.to_string()))
        })
    }

    fn create_subpen(
        &self,
        req: CreateSubpenActionRequest,
    ) -> ActionFuture<'_, serde_json::Value> {
        Box::pin(async move {
            let outcome = {
                let _guard = self.store_lock.lock().await;
                let mut store =
                    ClientStore::open(self.state_dir.clone()).map_err(|e| map_ops_err(e.into()))?;
                let keychain = LocalFileKeychain::open(self.state_dir.join("keys"))
                    .map_err(|e| map_ops_err(e.into()))?;
                ops::create_subpen(
                    &mut store,
                    &keychain,
                    &req.pen,
                    &req.subpen,
                    req.admin_device,
                    req.offline.unwrap_or(false),
                    self.allow_insecure_http,
                )
                .await
                .map_err(map_ops_err)?
            };
            self.refresh_live_state().await;
            serde_json::to_value(outcome).map_err(|e| AdminActionError::Internal(e.to_string()))
        })
    }

    fn add_share(&self, req: AddShareActionRequest) -> ActionFuture<'_, serde_json::Value> {
        Box::pin(async move {
            let outcome = {
                let _guard = self.store_lock.lock().await;
                let mut store =
                    ClientStore::open(self.state_dir.clone()).map_err(|e| map_ops_err(e.into()))?;
                let keychain = LocalFileKeychain::open(self.state_dir.join("keys"))
                    .map_err(|e| map_ops_err(e.into()))?;
                ops::add_share(
                    &mut store,
                    &keychain,
                    &req.pen,
                    &req.share,
                    &req.host_pubkey,
                    req.display_name,
                    req.subpen,
                    req.grant_id,
                    req.offline.unwrap_or(false),
                    self.allow_insecure_http,
                )
                .await
                .map_err(map_ops_err)?
            };
            self.refresh_live_state().await;
            serde_json::to_value(outcome).map_err(|e| AdminActionError::Internal(e.to_string()))
        })
    }

    fn remove_share(&self, req: RemoveShareActionRequest) -> ActionFuture<'_, serde_json::Value> {
        Box::pin(async move {
            let outcome = {
                let _guard = self.store_lock.lock().await;
                let mut store =
                    ClientStore::open(self.state_dir.clone()).map_err(|e| map_ops_err(e.into()))?;
                let keychain = LocalFileKeychain::open(self.state_dir.join("keys"))
                    .map_err(|e| map_ops_err(e.into()))?;
                ops::remove_share(
                    &mut store,
                    &keychain,
                    &req.pen,
                    &req.share,
                    req.subpen,
                    req.offline.unwrap_or(false),
                    self.allow_insecure_http,
                )
                .await
                .map_err(map_ops_err)?
            };
            self.refresh_live_state().await;
            serde_json::to_value(outcome).map_err(|e| AdminActionError::Internal(e.to_string()))
        })
    }

    fn issue_cert_grant(
        &self,
        req: IssueCertGrantActionRequest,
    ) -> ActionFuture<'_, serde_json::Value> {
        Box::pin(async move {
            let outcome = {
                let _guard = self.store_lock.lock().await;
                let mut store =
                    ClientStore::open(self.state_dir.clone()).map_err(|e| map_ops_err(e.into()))?;
                let keychain = LocalFileKeychain::open(self.state_dir.join("keys"))
                    .map_err(|e| map_ops_err(e.into()))?;
                // #4416: Admin UI MUST NEVER populate local `auto_renew_grants`!
                let pen_target = ops::PenTarget {
                    pen_slug: req.pen,
                    subpen_slug: req.subpen,
                };
                ops::issue_cert_grant(
                    &mut store,
                    &keychain,
                    &pen_target,
                    &req.host_pubkey,
                    req.scope_salt,
                    req.ttl_days.unwrap_or(DEFAULT_ADMIN_GRANT_TTL_DAYS),
                    false,
                    req.offline.unwrap_or(false),
                    self.allow_insecure_http,
                )
                .await
                .map_err(map_ops_err)?
            };
            self.refresh_live_state().await;
            serde_json::to_value(outcome).map_err(|e| AdminActionError::Internal(e.to_string()))
        })
    }

    fn sync_pen(&self, req: SyncPenActionRequest) -> ActionFuture<'_, serde_json::Value> {
        Box::pin(async move {
            let outcome = if let Some(ref daemon) = self.daemon {
                daemon.trigger_sync(&req.pen).await.map_err(map_ops_err)?
            } else {
                // Lock-free 3-stage sync (C5): never hold store_lock across network I/O.
                let prepared = {
                    let _guard = self.store_lock.lock().await;
                    let store = ClientStore::open(self.state_dir.clone())
                        .map_err(|e| map_ops_err(e.into()))?;
                    let keychain = LocalFileKeychain::open(self.state_dir.join("keys"))
                        .map_err(|e| map_ops_err(e.into()))?;
                    ops::prepare_pen_sync(
                        &store,
                        &keychain,
                        &req.pen,
                        None,
                        self.allow_insecure_http,
                    )
                    .map_err(map_ops_err)?
                };
                let fetched = ops::fetch_pen_sync_network(&prepared)
                    .await
                    .map_err(map_ops_err)?;
                let (out, _) = {
                    let _guard = self.store_lock.lock().await;
                    let mut store = ClientStore::open(self.state_dir.clone())
                        .map_err(|e| map_ops_err(e.into()))?;
                    let keychain = LocalFileKeychain::open(self.state_dir.join("keys"))
                        .map_err(|e| map_ops_err(e.into()))?;
                    ops::apply_pen_sync_result(
                        &mut store,
                        &keychain,
                        &prepared,
                        fetched,
                        false,
                        false,
                    )
                    .map_err(map_ops_err)?
                };
                self.refresh_live_state().await;
                out
            };
            serde_json::to_value(outcome).map_err(|e| AdminActionError::Internal(e.to_string()))
        })
    }

    fn execute_owner_mutation<'a>(
        &'a self,
        mutation: &'a OwnerMutationRequest,
    ) -> ActionFuture<'a, serde_json::Value> {
        Box::pin(async move {
            match mutation.kind {
                OwnerMutationKind::RevokeDevice => {
                    let outcome = {
                        let _guard = self.store_lock.lock().await;
                        let mut store = ClientStore::open(self.state_dir.clone())
                            .map_err(|e| map_ops_err(e.into()))?;
                        let keychain = LocalFileKeychain::open(self.state_dir.join("keys"))
                            .map_err(|e| map_ops_err(e.into()))?;
                        ops::kick_device(
                            &mut store,
                            &keychain,
                            &mutation.pen_slug,
                            &mutation.target,
                            self.allow_insecure_http,
                        )
                        .await
                        .map_err(map_ops_err)?
                    };
                    self.refresh_live_state().await;
                    serde_json::to_value(outcome)
                        .map_err(|e| AdminActionError::Internal(e.to_string()))
                }
                OwnerMutationKind::GrantSubPenAdmin => {
                    let (subpen_slug, admin_device_hex) =
                        parse_grant_subpen_admin_target(&mutation.target)?;
                    let outcome = {
                        let _guard = self.store_lock.lock().await;
                        let mut store = ClientStore::open(self.state_dir.clone())
                            .map_err(|e| map_ops_err(e.into()))?;
                        let keychain = LocalFileKeychain::open(self.state_dir.join("keys"))
                            .map_err(|e| map_ops_err(e.into()))?;
                        ops::grant_subpen_admin(
                            &mut store,
                            &keychain,
                            &mutation.pen_slug,
                            &subpen_slug,
                            &admin_device_hex,
                            false,
                            self.allow_insecure_http,
                        )
                        .await
                        .map_err(map_ops_err)?
                    };
                    self.refresh_live_state().await;
                    serde_json::to_value(outcome)
                        .map_err(|e| AdminActionError::Internal(e.to_string()))
                }
                OwnerMutationKind::RotateOwner | OwnerMutationKind::RotateRecoveryKey => {
                    Err(AdminActionError::BadRequest(
                        "recovery operations require the CLI (`hogman recover`) so 24-word phrases never enter the browser"
                            .to_owned(),
                    ))
                }
                OwnerMutationKind::CreateInvite
                | OwnerMutationKind::ApproveDevice
                | OwnerMutationKind::AddShare
                | OwnerMutationKind::RemoveShare
                | OwnerMutationKind::IssueCertGrant => Err(AdminActionError::BadRequest(
                    "use the dedicated /api/actions/* endpoint for this owner operation".to_owned(),
                )),
            }
        })
    }
}
