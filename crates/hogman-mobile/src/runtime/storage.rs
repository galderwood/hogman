//! In-memory pen, scope, and identity state storage, snapshots, genesis pins,
//! quarantine transitions (`on_revoked*`), and explicit pen identity deletion.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use hogman_dag::{AuthorityState, DagError, Gmk, GroupId, SubPenId};
use hogman_net::endpoint::PenEndpointConfig;
use tracing::info;
use zeroize::Zeroize;

use super::RuntimeInner;
use super::types::{
    MobileEvent, PenGenesisPin, PenIdentitySnapshot, PreservedPenIdentity, QuarantineReport,
    RuntimeSnapshot, ScopeSnapshot,
};
use crate::proxy::{BlindConnectProxy, ScopeProxyPolicy, ScopeUpstreamDialer};
use crate::{MobileError, Result};

pub(super) struct PenState {
    pub(super) gmk: Option<Gmk>,
    pub(super) quarantined: bool,
    pub(super) quarantine_reason: Option<String>,
    pub(super) pending_delete: bool,
    pub(super) pending_delete_reason: Option<String>,
    pub(super) active_scopes: HashSet<String>,
    pub(super) authority_state: Option<AuthorityState>,
    pub(super) genesis_pin: Option<PenGenesisPin>,
    pub(super) endpoint_config: Option<PenEndpointConfig>,
}

impl PenState {
    pub(super) fn new() -> Self {
        Self {
            gmk: None,
            quarantined: false,
            quarantine_reason: None,
            pending_delete: false,
            pending_delete_reason: None,
            active_scopes: HashSet::new(),
            authority_state: None,
            genesis_pin: None,
            endpoint_config: None,
        }
    }

    pub(super) fn clear_endpoint_config(&mut self) {
        if let Some(mut cfg) = self.endpoint_config.take() {
            cfg.secret_key_bytes.zeroize();
        }
    }
}

pub(super) struct ScopeState {
    pub(super) scope_id: String,
    pub(super) pen_id: GroupId,
    pub(super) pen_slug: String,
    pub(super) subpen_id: Option<SubPenId>,
    pub(super) subpen_slug: Option<String>,
    pub(super) pen_apex: String,
    pub(super) policy: ScopeProxyPolicy,
    pub(super) dialer: Arc<dyn ScopeUpstreamDialer>,
    pub(super) gmk: Option<Gmk>,
    pub(super) bound_port: u16,
    pub(super) proxy: Option<BlindConnectProxy>,
    pub(super) quarantined: bool,
    pub(super) quarantine_reason: Option<String>,
}

#[derive(Default)]
pub(super) struct RuntimeState {
    pub(super) backgrounded: bool,
    pub(super) pens: HashMap<GroupId, PenState>,
    pub(super) identities: HashMap<GroupId, PreservedPenIdentity>,
    pub(super) scopes: HashMap<String, ScopeState>,
}

impl RuntimeInner {
    pub(super) fn set_pen_genesis_pin(&self, pen_id: GroupId, pin: PenGenesisPin) -> Result<()> {
        pin.validate()?;
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let pen = guard.pens.entry(pen_id).or_insert_with(PenState::new);
        let mut final_pin = pin;
        if let Some(ref existing_pin) = pen.genesis_pin {
            if existing_pin.genesis_hash != final_pin.genesis_hash {
                return Err(MobileError::Dag(DagError::Unauthorized(
                    "cannot replace pinned genesis_hash with a different Genesis root".to_owned(),
                )));
            }
            if final_pin.min_owner_epoch < existing_pin.min_owner_epoch {
                return Err(MobileError::Dag(DagError::RollbackRejected(format!(
                    "cannot lower pinned min_owner_epoch from {} to {}",
                    existing_pin.min_owner_epoch, final_pin.min_owner_epoch
                ))));
            }
            if existing_pin.pk_owner != final_pin.pk_owner {
                return Err(MobileError::Dag(DagError::Unauthorized(
                    "cannot replace pinned Genesis pk_owner with a different key".to_owned(),
                )));
            }
            if existing_pin.max_attestation_owner_epoch > 0
                && final_pin.max_attestation_owner_epoch > 0
                && final_pin.max_attestation_owner_epoch < existing_pin.max_attestation_owner_epoch
            {
                return Err(MobileError::Dag(DagError::RollbackRejected(format!(
                    "cannot lower pinned max_attestation_owner_epoch from {} to {}",
                    existing_pin.max_attestation_owner_epoch, final_pin.max_attestation_owner_epoch
                ))));
            }
            final_pin.max_attestation_owner_epoch = final_pin
                .max_attestation_owner_epoch
                .max(existing_pin.max_attestation_owner_epoch)
                .max(final_pin.min_owner_epoch);
            if existing_pin.max_attestation_recovery_epoch > 0
                && final_pin.max_attestation_recovery_epoch > 0
                && final_pin.max_attestation_recovery_epoch
                    < existing_pin.max_attestation_recovery_epoch
            {
                return Err(MobileError::Dag(DagError::RollbackRejected(format!(
                    "cannot lower pinned max_attestation_recovery_epoch from {} to {}",
                    existing_pin.max_attestation_recovery_epoch,
                    final_pin.max_attestation_recovery_epoch
                ))));
            }
            final_pin.max_attestation_recovery_epoch = final_pin
                .max_attestation_recovery_epoch
                .max(existing_pin.max_attestation_recovery_epoch)
                .max(1);
            if let (Some(ex_sig), Some(new_sig)) = (existing_pin.min_sig_alg, final_pin.min_sig_alg)
                && new_sig < ex_sig
            {
                return Err(MobileError::Dag(DagError::RollbackRejected(format!(
                    "cannot lower pinned min_sig_alg from {:?} to {:?}",
                    ex_sig, new_sig
                ))));
            }
            final_pin.min_sig_alg = match (existing_pin.min_sig_alg, final_pin.min_sig_alg) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
            if let (Some(ex_wrap), Some(new_wrap)) =
                (existing_pin.min_wrap_alg, final_pin.min_wrap_alg)
                && new_wrap < ex_wrap
            {
                return Err(MobileError::Dag(DagError::RollbackRejected(format!(
                    "cannot lower pinned min_wrap_alg from {:?} to {:?}",
                    ex_wrap, new_wrap
                ))));
            }
            final_pin.min_wrap_alg = match (existing_pin.min_wrap_alg, final_pin.min_wrap_alg) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
            if existing_pin.head_seq > 0
                && final_pin.min_owner_epoch == existing_pin.min_owner_epoch
            {
                if final_pin.head_seq == 0 {
                    final_pin.head_seq = existing_pin.head_seq;
                    final_pin.head_hash = existing_pin.head_hash;
                    final_pin.head_is_checkpoint = existing_pin.head_is_checkpoint;
                    final_pin.prefix_chain_hash = existing_pin.prefix_chain_hash;
                    final_pin.revoked_pubkeys = existing_pin.revoked_pubkeys.clone();
                    final_pin.revoked_grants = existing_pin.revoked_grants.clone();
                } else if final_pin.head_seq < existing_pin.head_seq {
                    return Err(MobileError::Dag(DagError::RollbackRejected(format!(
                        "cannot lower pinned head_seq from {} to {} within owner_epoch {}",
                        existing_pin.head_seq, final_pin.head_seq, existing_pin.min_owner_epoch
                    ))));
                } else if final_pin.head_seq == existing_pin.head_seq {
                    if final_pin.head_hash != existing_pin.head_hash {
                        return Err(MobileError::Dag(DagError::InvalidLog(format!(
                            "cannot replace pinned head_hash at seq {} within owner_epoch {}",
                            existing_pin.head_seq, existing_pin.min_owner_epoch
                        ))));
                    }
                    final_pin.head_is_checkpoint =
                        final_pin.head_is_checkpoint || existing_pin.head_is_checkpoint;
                    final_pin.prefix_chain_hash = final_pin
                        .prefix_chain_hash
                        .or(existing_pin.prefix_chain_hash);
                    final_pin
                        .revoked_pubkeys
                        .extend(existing_pin.revoked_pubkeys.iter().copied());
                    final_pin
                        .revoked_grants
                        .extend(existing_pin.revoked_grants.iter().copied());
                }
            }
        }
        if let Some(ref state) = pen.authority_state {
            final_pin.verify_state(pen_id, state)?;
            final_pin = final_pin.advance_from_state(state);
        }
        pen.genesis_pin = Some(final_pin);
        Ok(())
    }

    pub(super) fn pen_genesis_pin(&self, pen_id: &GroupId) -> Option<PenGenesisPin> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.pens.get(pen_id).and_then(|p| p.genesis_pin.clone())
    }

    pub(super) fn pen_authority_state(&self, pen_id: &GroupId) -> Option<AuthorityState> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .pens
            .get(pen_id)
            .and_then(|p| p.authority_state.clone())
    }

    pub(super) fn is_backgrounded(&self) -> bool {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.backgrounded
    }

    pub(super) fn cancel_all_proxies_sync(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for scope in guard.scopes.values_mut() {
            // Dropping BlindConnectProxy immediately cancels its CancellationToken
            // and aborts the accept task.
            let _ = scope.proxy.take();
        }
    }

    /// Quarantines a scope on remote-kick (`RevokeDevice(self)`) or Sub-Pen kick
    /// (`SubPenRemoveMember`).
    ///
    /// - If `scope_id` is a Root-Pen scope (`subpen_slug == None`), quarantines the
    ///   entire pen and all child Sub-Pen scopes belonging to that pen.
    /// - If `scope_id` is a Sub-Pen scope (`subpen_slug == Some(_)`), quarantines
    ///   that Sub-Pen scope (and also deactivates the pen endpoint & zeros pen `GMK`
    ///   if no other active scopes remain for the pen).
    /// - Always preserves the pen's identity keypair and `pk_recovery` pin until
    ///   explicit user deletion via [`Self::delete_pen_identity`].
    pub(super) async fn on_revoked(
        &self,
        scope_id: &str,
        reason: String,
    ) -> Result<(QuarantineReport, Vec<MobileEvent>)> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let (pen_id, is_root_pen_scope) = {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(scope) = guard.scopes.get(scope_id) else {
                return Err(MobileError::ScopeNotFound(scope_id.to_owned()));
            };
            (scope.pen_id, scope.subpen_slug.is_none())
        };

        if is_root_pen_scope {
            self.on_revoked_pen_locked(pen_id, reason).await
        } else {
            self.on_revoked_subpen_locked(scope_id, reason).await
        }
    }

    /// Quarantines an entire pen (root scope + all Sub-Pen scopes, or even when
    /// no root scope or no active scopes exist), tearing down all loopback proxies
    /// and the `iroh` endpoint, explicitly zeroizing `GMK`, preserving the pen
    /// identity keypair & `pk_recovery` pin, and returning quarantine events to emit.
    pub(super) async fn on_revoked_pen(
        &self,
        pen_id: GroupId,
        reason: String,
    ) -> Result<(QuarantineReport, Vec<MobileEvent>)> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.on_revoked_pen_locked(pen_id, reason).await
    }

    async fn on_revoked_pen_locked(
        &self,
        pen_id: GroupId,
        reason: String,
    ) -> Result<(QuarantineReport, Vec<MobileEvent>)> {
        struct AffectedScope {
            scope_id: String,
            subpen_id: Option<SubPenId>,
            scope_kind: String,
            proxy: Option<BlindConnectProxy>,
        }

        let (affected, pen_slug, pk_recovery, gmk_zeroized) = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(identity) = guard.identities.get(&pen_id) else {
                return Err(MobileError::PenNotFound(pen_id));
            };
            let pk_recovery = identity.pk_recovery;
            let pen_slug = identity.pen_slug.clone();

            let mut gmk_zeroized = false;
            let pen = guard.pens.entry(pen_id).or_insert_with(PenState::new);
            if let Some(mut gmk) = pen.gmk.take() {
                gmk.zeroize();
                gmk_zeroized = true;
            }
            pen.quarantined = true;
            pen.quarantine_reason = Some(reason.clone());
            pen.active_scopes.clear();
            pen.clear_endpoint_config();

            let mut affected = Vec::new();
            for scope in guard.scopes.values_mut().filter(|s| s.pen_id == pen_id) {
                if let Some(mut gmk) = scope.gmk.take() {
                    gmk.zeroize();
                    gmk_zeroized = true;
                }
                scope.quarantined = true;
                scope.quarantine_reason = Some(reason.clone());
                affected.push(AffectedScope {
                    scope_id: scope.scope_id.clone(),
                    subpen_id: scope.subpen_id,
                    scope_kind: if scope.subpen_slug.is_some() {
                        "subpen".to_owned()
                    } else {
                        "pen".to_owned()
                    },
                    proxy: scope.proxy.take(),
                });
            }

            (affected, pen_slug, pk_recovery, gmk_zeroized)
        };

        // Tear down every affected loopback listener and the pen's iroh Endpoint
        // strictly BEFORE returning events for native kick callback delivery.
        let mut affected = affected;
        affected.sort_by(|a, b| a.scope_id.cmp(&b.scope_id));

        let mut quarantined_scopes = Vec::with_capacity(affected.len());
        let mut events = Vec::with_capacity(affected.len() + 1);
        let mut had_root_pen_event = false;
        for item in affected {
            if let Some(proxy) = item.proxy {
                proxy.shutdown().await;
            }
            if item.scope_kind == "pen" {
                had_root_pen_event = true;
            }
            quarantined_scopes.push(item.scope_id.clone());
            events.push(MobileEvent::ScopeQuarantined {
                scope_id: item.scope_id,
                pen_id,
                subpen_id: item.subpen_id,
                scope_kind: item.scope_kind,
                purge_webview_data: true,
                identity_preserved: true,
                reason: reason.clone(),
            });
        }
        // When quarantining a pen with zero active scopes or only Sub-Pen scopes,
        // also emit a pen-level quarantine event so native hosts purge root pen caches.
        if !had_root_pen_event {
            events.push(MobileEvent::ScopeQuarantined {
                scope_id: pen_slug,
                pen_id,
                subpen_id: None,
                scope_kind: "pen".to_owned(),
                purge_webview_data: true,
                identity_preserved: true,
                reason: reason.clone(),
            });
        }
        let _ = self.endpoints.deactivate_pen(pen_id.as_bytes()).await;

        info!(
            %pen_id,
            scopes = ?quarantined_scopes,
            "pen quarantined; GMK zeroized and identity + pk_recovery preserved"
        );

        Ok((
            QuarantineReport {
                pen_id,
                quarantined_scopes,
                gmk_zeroized,
                identity_preserved: true,
                pk_recovery,
                reason,
            },
            events,
        ))
    }

    async fn on_revoked_subpen_locked(
        &self,
        scope_id: &str,
        reason: String,
    ) -> Result<(QuarantineReport, Vec<MobileEvent>)> {
        let (pen_id, subpen_id, proxy, pk_recovery, gmk_zeroized, deactivate_pen) = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(scope) = guard.scopes.get_mut(scope_id) else {
                return Err(MobileError::ScopeNotFound(scope_id.to_owned()));
            };
            let pen_id = scope.pen_id;
            let subpen_id = scope.subpen_id;
            let mut gmk_zeroized = false;
            if let Some(mut gmk) = scope.gmk.take() {
                gmk.zeroize();
                gmk_zeroized = true;
            }
            scope.quarantined = true;
            scope.quarantine_reason = Some(reason.clone());
            let proxy = scope.proxy.take();

            let mut deactivate_pen = false;
            if let Some(pen) = guard.pens.get_mut(&pen_id) {
                pen.active_scopes.remove(scope_id);
                if pen.active_scopes.is_empty() {
                    if let Some(mut gmk) = pen.gmk.take() {
                        gmk.zeroize();
                        gmk_zeroized = true;
                    }
                    pen.clear_endpoint_config();
                    deactivate_pen = true;
                }
            }

            let pk_recovery = guard
                .identities
                .get(&pen_id)
                .ok_or(MobileError::PenNotFound(pen_id))?
                .pk_recovery;

            (
                pen_id,
                subpen_id,
                proxy,
                pk_recovery,
                gmk_zeroized,
                deactivate_pen,
            )
        };

        if let Some(p) = proxy {
            p.shutdown().await;
        }
        if deactivate_pen {
            let _ = self.endpoints.deactivate_pen(pen_id.as_bytes()).await;
        }

        let events = vec![MobileEvent::ScopeQuarantined {
            scope_id: scope_id.to_owned(),
            pen_id,
            subpen_id,
            scope_kind: "subpen".to_owned(),
            purge_webview_data: true,
            identity_preserved: true,
            reason: reason.clone(),
        }];

        info!(
            scope_id = %scope_id,
            %pen_id,
            "sub-pen scope quarantined; loopback closed and identity + pk_recovery preserved"
        );

        Ok((
            QuarantineReport {
                pen_id,
                quarantined_scopes: vec![scope_id.to_owned()],
                gmk_zeroized,
                identity_preserved: true,
                pk_recovery,
                reason,
            },
            events,
        ))
    }

    /// Reversibly suspends a pen during a Layer-0 `DeletePen` grace window:
    /// tears down active loopback proxies and deactivates the pen's `iroh`
    /// endpoint WITHOUT zeroizing `GMK`, purging WebViews, or setting
    /// `quarantined = true`, so `CancelDelete` / `RotateOwner` can resume cleanly.
    pub(super) async fn suspend_pen_pending_delete(&self, pen_id: GroupId, reason: String) {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let proxies: Vec<BlindConnectProxy> = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let pen = guard.pens.entry(pen_id).or_insert_with(PenState::new);
            if pen.quarantined {
                return;
            }
            if let Some(state) = pen.authority_state.as_ref()
                && !state.is_pending_delete()
            {
                pen.pending_delete = false;
                pen.pending_delete_reason = None;
                return;
            }
            pen.pending_delete = true;
            pen.pending_delete_reason = Some(reason);
            guard
                .scopes
                .values_mut()
                .filter(|s| s.pen_id == pen_id)
                .filter_map(|s| s.proxy.take())
                .collect()
        };
        for proxy in proxies {
            proxy.shutdown().await;
        }
        let _ = self.endpoints.deactivate_pen(pen_id.as_bytes()).await;
    }

    /// Explicitly deletes a pen's preserved identity keypair and `pk_recovery` pin
    /// (called ONLY upon explicit user deletion, never automatically on remote kick).
    pub(super) async fn delete_pen_identity(&self, pen_id: GroupId) -> bool {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let (proxies, removed_identity) = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut proxies = Vec::new();
            let scope_ids: Vec<String> = guard
                .scopes
                .iter()
                .filter(|(_, s)| s.pen_id == pen_id)
                .map(|(id, _)| id.clone())
                .collect();
            for id in scope_ids {
                if let Some(mut s) = guard.scopes.remove(&id) {
                    if let Some(mut gmk) = s.gmk.take() {
                        gmk.zeroize();
                    }
                    if let Some(p) = s.proxy.take() {
                        proxies.push(p);
                    }
                }
            }
            if let Some(mut pen) = guard.pens.remove(&pen_id) {
                if let Some(mut gmk) = pen.gmk.take() {
                    gmk.zeroize();
                }
                pen.clear_endpoint_config();
            }
            let removed_identity = guard.identities.remove(&pen_id).is_some();
            (proxies, removed_identity)
        };

        for p in proxies {
            p.shutdown().await;
        }
        let _ = self.endpoints.deactivate_pen(pen_id.as_bytes()).await;
        removed_identity
    }

    pub(super) fn get_scope_port(&self, scope_id: &str) -> Result<u16> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(scope) = guard.scopes.get(scope_id) else {
            return Err(MobileError::ScopeNotFound(scope_id.to_owned()));
        };
        if scope.quarantined {
            return Err(MobileError::Quarantined(format!(
                "scope {scope_id:?} is quarantined"
            )));
        }
        if let Some(pen) = guard.pens.get(&scope.pen_id)
            && pen.pending_delete
        {
            return Err(MobileError::Quarantined(format!(
                "scope {scope_id:?} is suspended (pen is pending deletion)"
            )));
        }
        Ok(scope.bound_port)
    }

    pub(super) fn preserved_identity_snapshot(
        &self,
        pen_id: &GroupId,
    ) -> Option<PenIdentitySnapshot> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let identity = guard.identities.get(pen_id)?;
        let pen = guard.pens.get(pen_id);
        Some(PenIdentitySnapshot {
            pen_id: identity.pen_id,
            pen_slug: identity.pen_slug.clone(),
            device_public_key: identity.device_public_key(),
            pk_recovery: identity.pk_recovery,
            pen_quarantined: pen.map(|p| p.quarantined).unwrap_or(false),
            has_gmk_in_memory: pen.and_then(|p| p.gmk.as_ref()).is_some(),
            endpoint_active: self.endpoints.get_active(pen_id.as_bytes()).is_some(),
        })
    }

    pub(super) fn snapshot(&self) -> RuntimeSnapshot {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut scopes: Vec<ScopeSnapshot> = guard
            .scopes
            .values()
            .map(|s| ScopeSnapshot {
                scope_id: s.scope_id.clone(),
                pen_id: s.pen_id,
                pen_slug: s.pen_slug.clone(),
                subpen_id: s.subpen_id,
                subpen_slug: s.subpen_slug.clone(),
                pen_apex: s.pen_apex.clone(),
                bound_port: s.bound_port,
                listener_running: s.proxy.is_some(),
                quarantined: s.quarantined,
                quarantine_reason: s.quarantine_reason.clone(),
                has_gmk_in_memory: s.gmk.is_some(),
            })
            .collect();
        scopes.sort_by(|a, b| a.scope_id.cmp(&b.scope_id));

        let mut pen_identities: Vec<PenIdentitySnapshot> = guard
            .identities
            .values()
            .map(|id| {
                let pen = guard.pens.get(&id.pen_id);
                PenIdentitySnapshot {
                    pen_id: id.pen_id,
                    pen_slug: id.pen_slug.clone(),
                    device_public_key: id.device_public_key(),
                    pk_recovery: id.pk_recovery,
                    pen_quarantined: pen.map(|p| p.quarantined).unwrap_or(false),
                    has_gmk_in_memory: pen.and_then(|p| p.gmk.as_ref()).is_some(),
                    endpoint_active: self.endpoints.get_active(id.pen_id.as_bytes()).is_some(),
                }
            })
            .collect();
        pen_identities.sort_by_key(|a| a.pen_id);

        RuntimeSnapshot {
            worker_threads: self.worker_threads,
            scopes,
            pen_identities,
        }
    }
}
