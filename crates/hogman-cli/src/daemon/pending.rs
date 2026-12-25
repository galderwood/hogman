//! Background pending-join auto-sync poller, TTL expiry local cleanup (`#4392`, `#4395`),
//! and on-disk `ClientStore` watcher for newly joined pens.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tracing::{debug, info, warn};

use hogman_dag::GroupId;

use crate::ops;
use crate::state::{
    ClientStore, KeychainSlot, KeychainStore, LocalFileKeychain, PenLifecycleStatus,
};

use super::reconcile::LockFreeSyncOutcome;
use super::runtime::DaemonInner;

impl DaemonInner {
    /// Removes an expired pending-join pen (`head_seq == 0` past `pending_invite_expires_at_unix`)
    /// from local `ClientStore` and wipes its local keychain slots so it never polls forever (`#4395`).
    pub(super) async fn cleanup_expired_pending_pen(&self, group_id: &GroupId) {
        let removed = {
            let _guard = self.store_lock.lock().await;
            let state_dir = self.config.state_dir.clone();
            let gid = *group_id;
            tokio::task::spawn_blocking(move || {
                let mut store = match ClientStore::open(state_dir.clone()) {
                    Ok(s) => s,
                    Err(err) => {
                        warn!(
                            group_id = %gid.to_hex(),
                            %err,
                            "failed opening ClientStore while cleaning up expired pending-join pen"
                        );
                        return false;
                    }
                };
                let removed_pending = match store
                    .remove_pending_pen_if_still_pending(&gid, ops::unix_now_secs())
                {
                    Ok(removed) => removed,
                    Err(err) => {
                        warn!(
                            group_id = %gid.to_hex(),
                            %err,
                            "failed removing expired pending-join pen from ClientStore"
                        );
                        return false;
                    }
                };
                if !removed_pending {
                    return false;
                }
                match LocalFileKeychain::open(state_dir.join("keys")) {
                    Ok(keychain) => {
                        if let Err(err) =
                            keychain.delete_secret(&KeychainSlot::device_hybrid_kem(gid))
                        {
                            warn!(
                                group_id = %gid.to_hex(),
                                %err,
                                "failed deleting device hybrid KEM key for expired pending-join pen"
                            );
                        }
                        if let Err(err) = keychain.delete_secret(&KeychainSlot::pen_gmk(gid)) {
                            warn!(
                                group_id = %gid.to_hex(),
                                %err,
                                "failed deleting GMK slot for expired pending-join pen"
                            );
                        }
                    }
                    Err(err) => {
                        warn!(
                            group_id = %gid.to_hex(),
                            %err,
                            "failed opening LocalFileKeychain to wipe expired pending-join pen secrets"
                        );
                    }
                }
                true
            })
            .await
            .unwrap_or_else(|err| {
                warn!(
                    group_id = %group_id.to_hex(),
                    %err,
                    "expired pending-join cleanup task panicked"
                );
                false
            })
        };
        if removed {
            info!(
                group_id = %group_id.to_hex(),
                "removed expired pending-join pen after invite TTL elapsed"
            );
        }
    }

    pub(super) fn prune_pending_tasks_not_in(&self, known_ids: &HashSet<GroupId>) {
        let mut tasks = self
            .pending_join_tasks
            .lock()
            .expect("pending_join_tasks lock poisoned");
        let stale: Vec<GroupId> = tasks
            .keys()
            .copied()
            .filter(|gid| !known_ids.contains(gid))
            .collect();
        for gid in stale {
            if let Some(handle) = tasks.remove(&gid) {
                handle.abort();
            }
        }
    }

    pub(super) fn stop_pending_join_task(&self, group_id: &GroupId) {
        if let Some(handle) = self
            .pending_join_tasks
            .lock()
            .expect("pending_join_tasks lock poisoned")
            .remove(group_id)
        {
            handle.abort();
        }
    }

    pub(super) fn ensure_pending_join_poller(self: &Arc<Self>, group_id: GroupId) {
        let mut tasks = self
            .pending_join_tasks
            .lock()
            .expect("pending_join_tasks lock poisoned");
        if let Some(existing) = tasks.get(&group_id)
            && !existing.is_finished()
        {
            return;
        }
        let inner_weak = Arc::downgrade(self);
        let cancel = self.cancel.clone();
        let interval_dur = self.config.sync_interval.max(Duration::from_millis(50));
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval_dur);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            ticker.tick().await;

            loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {}
                }
                if cancel.is_cancelled() {
                    break;
                }
                let Some(inner) = inner_weak.upgrade() else {
                    break;
                };

                // Check TTL expiry locally before hitting the registry (#4395).
                let expired_or_gone = {
                    let _guard = inner.store_lock.lock().await;
                    let state_dir = inner.config.state_dir.clone();
                    tokio::task::spawn_blocking(move || match ClientStore::open(state_dir) {
                        Err(err) => {
                            warn!(
                                group_id = %group_id.to_hex(),
                                %err,
                                "failed opening ClientStore during pending-join TTL check; keeping poller active"
                            );
                            None
                        }
                        Ok(s) => match s.get_pen(&group_id).cloned() {
                            None => Some(false),
                            Some(rec)
                                if rec.head_seq > 0
                                    || !matches!(rec.status, PenLifecycleStatus::Active) =>
                            {
                                Some(false)
                            }
                            Some(rec)
                                if rec
                                    .pending_invite_expires_at_unix
                                    .is_some_and(|exp| ops::unix_now_secs() >= exp) =>
                            {
                                Some(true)
                            }
                            Some(_) => None,
                        },
                    })
                    .await
                    .unwrap_or_else(|err| {
                        warn!(
                            group_id = %group_id.to_hex(),
                            %err,
                            "pending-join TTL check task panicked; keeping poller active"
                        );
                        None
                    })
                };
                if let Some(is_expired) = expired_or_gone {
                    if is_expired {
                        inner.cleanup_expired_pending_pen(&group_id).await;
                        inner.publish_snapshots().await;
                    }
                    let _ = inner
                        .pending_join_tasks
                        .lock()
                        .expect("pending_join_tasks lock poisoned")
                        .remove(&group_id);
                    break;
                }

                match inner.sync_pen_lock_free(group_id, true).await {
                    Ok(LockFreeSyncOutcome::PenRemovedLocally) => {
                        debug!(
                            group_id = %group_id.to_hex(),
                            "pending join removed locally; stopping poller"
                        );
                        let _ = inner
                            .pending_join_tasks
                            .lock()
                            .expect("pending_join_tasks lock poisoned")
                            .remove(&group_id);
                        if let Err(err) = inner.refresh_from_store().await {
                            warn!(
                                group_id = %group_id.to_hex(),
                                %err,
                                "pending join removal refresh_from_store failed"
                            );
                        }
                        break;
                    }
                    Ok(LockFreeSyncOutcome::Applied(res))
                        if res.0.head_seq > 0
                            && res.0.gmk_unwrap_ok
                            && !res.0.revoked
                            && !res.0.frozen
                            && !res.0.pending_delete =>
                    {
                        let out = res.0;
                        info!(
                            pen = %out.pen_slug,
                            group_id = %group_id.to_hex(),
                            head_seq = out.head_seq,
                            "pending join approved and synced; activating pen proxy & endpoint"
                        );
                        // Detach this poller's own JoinHandle without aborting before
                        // `refresh_from_store()` calls `stop_pending_join_task(&group_id)` so
                        // we never self-abort mid-activation (`H1`).
                        let _ = inner
                            .pending_join_tasks
                            .lock()
                            .expect("pending_join_tasks lock poisoned")
                            .remove(&group_id);
                        if let Err(err) = inner.refresh_from_store().await {
                            warn!(
                                group_id = %group_id.to_hex(),
                                %err,
                                "pending join activation refresh_from_store failed"
                            );
                        }
                        break;
                    }
                    Ok(LockFreeSyncOutcome::Applied(res))
                        if res.0.registry_access_denied
                            && !res.0.revoked
                            && !res.0.pending_delete =>
                    {
                        debug!(
                            group_id = %group_id.to_hex(),
                            "pending join still awaiting owner approval (HTTP 403)"
                        );
                    }
                    Ok(LockFreeSyncOutcome::Applied(_)) => {}
                    Err(err) => {
                        debug!(
                            group_id = %group_id.to_hex(),
                            %err,
                            "pending join poll failed; will retry"
                        );
                    }
                }
            }
        });
        tasks.insert(group_id, handle);
    }

    /// Spawns a lightweight background watcher that notices newly joined pens written to
    /// `client_state.json` by `hogman join` while the daemon is already running (`#4392`),
    /// and also consumes daemon-wide [`Self::reconcile_notify`] wakeups from per-pen loops.
    pub(super) fn spawn_store_watcher(self: &Arc<Self>) -> JoinHandle<()> {
        let inner_weak = Arc::downgrade(self);
        let cancel = self.cancel.clone();
        let reconcile_notify = Arc::clone(&self.reconcile_notify);
        let interval_dur = self.config.sync_interval.max(Duration::from_millis(100));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval_dur);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            ticker.tick().await;

            loop {
                let forced_reconcile = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = reconcile_notify.notified() => true,
                    _ = ticker.tick() => false,
                };
                if cancel.is_cancelled() {
                    break;
                }
                let Some(inner) = inner_weak.upgrade() else {
                    break;
                };

                if forced_reconcile {
                    if let Err(err) = inner.refresh_from_store().await {
                        warn!(%err, "daemon reconcile refresh_from_store failed");
                    }
                    continue;
                }

                let disk_active_ids: Vec<(GroupId, bool, Option<i64>)> = {
                    let _guard = inner.store_lock.lock().await;
                    let state_dir = inner.config.state_dir.clone();
                    match tokio::task::spawn_blocking(move || {
                        ClientStore::open(state_dir).map(|store| {
                            store
                                .list_pens()
                                .into_iter()
                                .filter(|p| matches!(p.status, PenLifecycleStatus::Active))
                                .map(|p| {
                                    (
                                        p.group_id,
                                        p.head_seq == 0,
                                        p.pending_invite_expires_at_unix,
                                    )
                                })
                                .collect()
                        })
                    })
                    .await
                    {
                        Ok(Ok(ids)) => ids,
                        _ => continue,
                    }
                };
                let now_unix = ops::unix_now_secs();
                let active_keys: HashSet<GroupId> =
                    inner.active_pens.lock().await.keys().copied().collect();
                let pending_keys: HashSet<GroupId> = inner
                    .pending_join_tasks
                    .lock()
                    .expect("pending_join_tasks lock poisoned")
                    .keys()
                    .copied()
                    .collect();

                let disk_active_ready: HashSet<GroupId> = disk_active_ids
                    .iter()
                    .filter(|(_, is_pending, _)| !*is_pending)
                    .map(|(gid, _, _)| *gid)
                    .collect();
                let disk_pending: HashSet<GroupId> = disk_active_ids
                    .iter()
                    .filter(|(_, is_pending, _)| *is_pending)
                    .map(|(gid, _, _)| *gid)
                    .collect();

                let needs_refresh = disk_active_ids.iter().any(|(gid, is_pending, exp_opt)| {
                    if *is_pending {
                        let expired = exp_opt.is_some_and(|exp| now_unix >= exp);
                        expired || !pending_keys.contains(gid)
                    } else {
                        !active_keys.contains(gid)
                    }
                }) || active_keys
                    .iter()
                    .any(|gid| !disk_active_ready.contains(gid))
                    || pending_keys.iter().any(|gid| !disk_pending.contains(gid));
                if needs_refresh && let Err(err) = inner.refresh_from_store().await {
                    warn!(%err, "daemon store watcher refresh_from_store failed");
                }
            }
        })
    }
}
