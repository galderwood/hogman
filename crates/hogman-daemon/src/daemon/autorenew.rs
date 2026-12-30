//! Owner local-only `0600` automatic `CertGrant` renewal and `<= 14d` expiry warning discovery
//! for Admin UI snapshots and `hogman doctor`.
//!
//! Guardrails enforced fail-closed on EVERY renewal:
//! 1. Reads ONLY local `0600` `rec.auto_renew_grants` (NEVER populated from registry or Admin UI).
//! 2. Renews ONLY when remaining lifetime is `<= max(ttl / 3, 1 hour)` (exact `30d` for a `90d`
//!    grant; `2d 8h` for a `7d` grant — never immediately due on the first tick).
//! 3. Syncs & re-verifies Layer-0 `AuthorityState` before signing (and re-checks under `store_lock`
//!    per `C5`): pen active & not frozen/quarantined, `state.is_host_active`, grant still active
//!    and unrevoked, and local key is active `pk_owner`.
//! 4. Issues an IDENTICAL narrow `IssueCertGrantOp` preserving the original `ttl_days` (`1..=90`)
//!    (never widens scope, never adds a host, never widens a short TTL to 90 days).
//! 5. Prunes revoked/demoted/unauthorized tracked grants instead of renewing.
//! 6. Records every renewal in `rec.auto_renew_audit` and emits a structured `tracing::info!` line.

use std::collections::BTreeMap;
use std::path::Path;

use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use hogman_dag::{
    AuthorityState, Ed25519PublicKey, GrantId, GroupId, IssueCertGrantOp, LogOp, PROTOCOL_VERSION,
    SigAlg, UnsignedLogEntry, sign_acme_root_grant,
};

use crate::ops;
use crate::registry_client::RegistryClient;
use crate::state::{
    AutoRenewAuditEntry, AutoRenewGrantRecord, AutoRenewScope, ClientStore, OwnerKeyAccess,
    OwnerKeyVaultStore, PenClientRecord, PenLifecycleStatus, open_hot_keychain, open_owner_vault,
    open_owner_vault_readonly,
};

/// Default renewal trigger window for a 90-day tracked grant (`<= 30 days`, i.e. `1/3` of TTL).
pub const AUTO_RENEW_THRESHOLD_SECS: i64 = 30 * 86_400;

/// Default renewal TTL for automatic server `CertGrant`s (`90 days`).
pub const AUTO_RENEW_TTL_DAYS: i64 = 90;

/// Surface expiry warnings in Admin UI snapshots, `hogman status`, and `hogman doctor` when
/// `<= 14 days` remain.
pub const EXPIRING_GRANT_WARN_THRESHOLD_SECS: i64 = 14 * 86_400;

/// Escalate expiring `CertGrant`s on password-sealed active-owner pens to a failure in
/// `hogman doctor` and `hogman status` when `< 7 days` remain, because background auto-renewal
/// cannot unlock a sealed `HGO1` owner vault unattended (`#6063`).
pub const EXPIRING_GRANT_SEALED_FAIL_THRESHOLD_SECS: i64 = 7 * 86_400;

/// Summary of an active host `CertGrant` whose best covering grant for `(host, scope)` expires
/// within [`EXPIRING_GRANT_WARN_THRESHOLD_SECS`] (`<= 14d`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiringCertGrantInfo {
    pub grant_id: GrantId,
    pub host_pubkey: Ed25519PublicKey,
    pub scope_label: String,
    pub expires_at_unix: i64,
    pub remaining_secs: i64,
}

/// Summary returned by [`run_autorenew_pass_for_pen`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutoRenewPassReport {
    pub renewed: Vec<AutoRenewAuditEntry>,
    pub pruned: usize,
    pub skipped_not_due: usize,
    pub skipped_idle_host: usize,
    pub needs_owner_unlock: usize,
}

/// Inspects `state.active_grants()` for active hosts (`state.is_host_active`) that currently
/// host `>= 1` active HTTPS (`Web` or `Folder`) share ([`ops::host_has_active_https_shares`])
/// and returns one warning per `(host_pubkey, scope)` whose latest non-revoked grant expires
/// within `<= 14 days`.
///
/// Grouping by `(host_pubkey, scope)` prevents false warnings during normal overlapping renewal
/// windows, and filtering to active HTTPS hosts prevents false expiry alerts on idle default-on
/// desktop member hosts (`v0.2.15` §3.3 / `RT-6`).
pub fn collect_expiring_cert_grants(
    state: &AuthorityState,
    rec: &PenClientRecord,
    state_dir: Option<&Path>,
    now_unix: i64,
) -> Vec<ExpiringCertGrantInfo> {
    if state.is_frozen()
        || state.is_pending_delete()
        || rec.is_quarantined()
        || rec.is_pending_delete()
    {
        return Vec::new();
    }

    let mut best_by_host: BTreeMap<Ed25519PublicKey, (GrantId, i64)> = BTreeMap::new();
    for (_, grant) in state.effective_active_grants() {
        let key = grant.host_pubkey;
        if !ops::host_has_active_https_shares(rec, state_dir, &key) {
            continue;
        }
        match best_by_host.get(&key) {
            Some(&(_, prev_exp)) if prev_exp >= grant.expires_at_unix => {}
            _ => {
                best_by_host.insert(key, (grant.grant_id, grant.expires_at_unix));
            }
        }
    }

    let mut out = Vec::new();
    for (host_pubkey, (grant_id, expires_at_unix)) in best_by_host {
        let remaining_secs = expires_at_unix.saturating_sub(now_unix);
        if remaining_secs <= EXPIRING_GRANT_WARN_THRESHOLD_SECS {
            out.push(ExpiringCertGrantInfo {
                grant_id,
                host_pubkey,
                scope_label: "root".to_owned(),
                expires_at_unix,
                remaining_secs,
            });
        }
    }
    out.sort_by(|a, b| {
        a.expires_at_unix
            .cmp(&b.expires_at_unix)
            .then_with(|| a.host_pubkey.cmp(&b.host_pubkey))
            .then_with(|| a.scope_label.cmp(&b.scope_label))
    });
    out
}

pub(super) struct PreparedRenewalOp {
    pub(super) old_grant_id: GrantId,
    pub(super) new_grant_id: GrantId,
    pub(super) host_pubkey: Ed25519PublicKey,
    pub(super) scope: AutoRenewScope,
    pub(super) scope_label: String,
    pub(super) ttl_days: u64,
    pub(super) expires_at_unix: i64,
    pub(super) signer_sk: hogman_dag::Ed25519SecretKey,
    pub(super) registry_url: url::Url,
    pub(super) entry: hogman_dag::SignedLogEntry,
}

pub(super) enum CandidateDecision {
    NotDue,
    /// Host currently advertises zero HTTPS (`Web`/`Folder`) shares while its grant is still
    /// unexpired: skip renewal without loading `sk_owner` and retain `auto_renew_grants` so
    /// creating a first HTTPS share before day 90 wakes auto-renewal automatically (`RT-6`).
    SkippedIdleHost,
    /// Active owner vault is locked (`HGO1` password-sealed); do NOT prune `auto_renew_grants`
    /// and do NOT prompt from background daemon (`I-137`).
    NeedsOwnerUnlock,
    Prune { reason: &'static str },
    Ready(Box<PreparedRenewalOp>),
}

pub(super) fn evaluate_candidate_under_lock(
    rec: &PenClientRecord,
    state: &AuthorityState,
    owner_vault: &dyn OwnerKeyVaultStore,
    cand: &AutoRenewGrantRecord,
    state_dir: Option<&Path>,
    now_unix: i64,
) -> anyhow::Result<CandidateDecision> {
    if state.is_frozen()
        || state.is_pending_delete()
        || rec.is_quarantined()
        || rec.is_pending_delete()
        || !matches!(rec.status, PenLifecycleStatus::Active)
    {
        return Ok(CandidateDecision::Prune {
            reason: "pen is frozen, pending deletion, or not active",
        });
    }
    if !state.is_host_active(&cand.host_pubkey) {
        return Ok(CandidateDecision::Prune {
            reason: "target host is no longer active",
        });
    }
    if state.revoked_grants().contains(&cand.grant_id) {
        return Ok(CandidateDecision::Prune {
            reason: "grant was explicitly revoked in Layer-0",
        });
    }
    let Some(live_grant) = state.active_grants().get(&cand.grant_id) else {
        return Ok(CandidateDecision::Prune {
            reason: "grant is no longer present in Layer-0 active_grants",
        });
    };
    if !state.is_grant_valid(live_grant) || live_grant.host_pubkey != cand.host_pubkey {
        return Ok(CandidateDecision::Prune {
            reason: "grant is no longer valid in Layer-0",
        });
    }

    // Active-HTTPS-only auto-renewal gate (`v0.2.15` §3.3 / `RT-6`): idle desktop hosts with zero
    // HTTPS (`Web`/`Folder`) shares generate zero background Layer-0 writes. Keep the tracking
    // record alive until expiry so enabling HTTPS before day 90 wakes auto-renewal seamlessly;
    // once expired unused while idle, prune cleanly.
    if !ops::host_has_active_https_shares(rec, state_dir, &cand.host_pubkey) {
        if live_grant.expires_at_unix <= now_unix {
            return Ok(CandidateDecision::Prune {
                reason: "idle host grant expired unused",
            });
        }
        return Ok(CandidateDecision::SkippedIdleHost);
    }

    // Check renewal window BEFORE loading `sk_owner` so periodic daemon ticks never pull
    // cold owner signing key material into memory while a grant is not yet due (`G5`).
    let ttl_days = cand.ttl_days.clamp(1, AUTO_RENEW_TTL_DAYS as u64);
    let ttl_secs = (ttl_days as i64).saturating_mul(86_400);
    let renew_window_secs = (ttl_secs / 3).max(3_600);
    let remaining = live_grant.expires_at_unix.saturating_sub(now_unix);
    if remaining > renew_window_secs {
        return Ok(CandidateDecision::NotDue);
    }

    let signer_sk = match owner_vault.try_load_unattended(rec.group_id)? {
        OwnerKeyAccess::Unlocked(keys) if keys.sk_owner.public_key() == state.pk_owner() => {
            keys.sk_owner
        }
        OwnerKeyAccess::Locked(info) => {
            // If authenticated public_meta proves this machine's sealed vault belongs to a
            // retired owner epoch, prune; otherwise keep `auto_renew_grants` intact so the
            // owner can renew interactively via `hogman grant renew --pen <pen>`.
            if let Some(pk) = info.active_pk_owner
                && pk != state.pk_owner()
            {
                return Ok(CandidateDecision::Prune {
                    reason: "sealed local owner key is no longer active pk_owner for CertGrant renewal",
                });
            }
            return Ok(CandidateDecision::NeedsOwnerUnlock);
        }
        OwnerKeyAccess::Absent | OwnerKeyAccess::Unlocked(_) => {
            return Ok(CandidateDecision::Prune {
                reason: "local key is no longer active pk_owner for CertGrant renewal",
            });
        }
    };
    let scope_label = "root".to_owned();

    let new_grant_id = GrantId::generate()?;
    let new_expires_at = now_unix
        .checked_add(ttl_secs)
        .ok_or_else(|| anyhow::anyhow!("auto-renew expires_at_unix overflow"))?;
    let ns1_grant_sig = sign_acme_root_grant(
        &signer_sk,
        &rec.group_id,
        state.owner_epoch(),
        &new_grant_id,
        &cand.host_pubkey,
        new_expires_at,
    );

    let entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: rec.group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: signer_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: new_grant_id,
            host_pubkey: cand.host_pubkey,
            expires_at_unix: new_expires_at,
            ns1_grant_sig,
        }),
    }
    .sign(&signer_sk)?;

    // Self-check against verified Layer-0 state before releasing the lock.
    let mut check_state = state.clone();
    check_state.apply_entry(entry.clone(), None)?;

    Ok(CandidateDecision::Ready(Box::new(PreparedRenewalOp {
        old_grant_id: cand.grant_id,
        new_grant_id,
        host_pubkey: cand.host_pubkey,
        scope: cand.scope.clone(),
        scope_label,
        ttl_days,
        expires_at_unix: new_expires_at,
        signer_sk,
        registry_url: rec.registry_url.clone(),
        entry,
    })))
}

/// Persists a committed auto-renew `IssueCertGrant` op into the local store and authority log.
///
/// Handles BOTH:
/// 1. Normal local advance (`state.head_seq() + 1 == decision.entry.body.seq`) — applies the entry
///    to the local authority log, updates `head_seq`/`head_hash`, replaces `old_grant_id` with
///    `new_grant_id`, records `audit_entry`, and saves both `client_state.json` and the log.
/// 2. Concurrent sync race (`state.head_seq() >= decision.entry.body.seq &&
///    state.active_grants().contains_key(&decision.new_grant_id)`) — a concurrent SSE/reconcile
///    sync already landed `decision.entry` into the local authority log while `append_entry` was
///    in flight. Still atomically replaces `old_grant_id` with `new_grant_id` and records
///    `audit_entry` so the next reconcile pass does NOT mint a duplicate grant!
pub(super) fn apply_committed_renewal_locally(
    store: &mut ClientStore,
    group_id: GroupId,
    decision: PreparedRenewalOp,
    audit_entry: &AutoRenewAuditEntry,
    now_unix: i64,
) -> anyhow::Result<bool> {
    let decision_seq = decision.entry.body.seq;
    let Some(mut state) = store.load_pen_authority_log(&group_id)? else {
        let _ = store.clear_pending_op(&group_id, decision_seq);
        return Ok(false);
    };

    let (should_save_log, grant_committed) = if state.head_seq() + 1 == decision_seq {
        if state.apply_entry(decision.entry.clone(), None).is_ok() {
            (true, true)
        } else {
            (false, false)
        }
    } else if state.head_seq() >= decision_seq
        && state.owner_epoch() == decision.entry.body.owner_epoch
        && state.active_grants().contains_key(&decision.new_grant_id)
    {
        (false, true)
    } else {
        (false, false)
    };

    if !grant_committed {
        let _ = store.clear_pending_op(&group_id, decision_seq);
        return Ok(false);
    }

    let old_grant_id = decision.old_grant_id;
    let new_grant_id = decision.new_grant_id;
    let host_pubkey = decision.host_pubkey;
    let scope = decision.scope;
    let ttl_days = decision.ttl_days;
    let expires_at_unix = decision.expires_at_unix;
    let audit_clone = audit_entry.clone();
    let state_head_seq = state.head_seq();
    let state_owner_epoch = state.owner_epoch();

    store.mutate_pen_with_locked_post_commit(
        &group_id,
        should_save_log.then_some(&state),
        |rec| {
            if should_save_log
                && (state_owner_epoch > rec.owner_epoch
                    || (state_owner_epoch == rec.owner_epoch && state_head_seq >= rec.head_seq))
            {
                rec.record_verified_authority_head(&state);
                rec.owner_epoch = state_owner_epoch;
            }
            rec.remove_auto_renew_for_grant(&old_grant_id);
            if !state.is_frozen()
                && !state.is_pending_delete()
                && state.is_host_active(&host_pubkey)
                && !state.revoked_grants().contains(&new_grant_id)
                && state.active_grants().contains_key(&new_grant_id)
            {
                rec.record_auto_renew_grant(AutoRenewGrantRecord {
                    grant_id: new_grant_id,
                    host_pubkey,
                    scope,
                    ttl_days,
                    last_renewed_at_unix: now_unix,
                    expires_at_unix,
                });
            }
            rec.push_auto_renew_audit(audit_clone);
            Ok(())
        },
        |_, root_dir| {
            let pending_path = root_dir
                .join("pending")
                .join(format!("{}-seq{decision_seq}.json", group_id.to_hex()));
            crate::state::wipe_and_remove_private_file(&pending_path)
        },
    )?;
    Ok(true)
}

/// Runs one fail-closed automatic `CertGrant` renewal pass for `group_id` using the `C5`
/// lock-free pattern (`store_lock` is NEVER held across registry HTTP I/O).
///
/// Callable both from the daemon reconcile loop and directly from deterministic tests.
pub async fn run_autorenew_pass_for_pen(
    state_dir: &Path,
    group_id: GroupId,
    store_lock: &Mutex<()>,
    allow_insecure_http: bool,
    now_unix: i64,
) -> anyhow::Result<AutoRenewPassReport> {
    let mut report = AutoRenewPassReport::default();

    // Quick check under brief lock: skip all network I/O when nothing is tracked locally.
    let tracked_snapshot: Vec<AutoRenewGrantRecord> = {
        let _guard = store_lock.lock().await;
        let sd = state_dir.to_path_buf();
        let snap_opt = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let store = ClientStore::open(sd)?;
            let Some(rec) = store.get_pen(&group_id) else {
                return Ok(None);
            };
            if !matches!(rec.status, PenLifecycleStatus::Active)
                || rec.head_seq == 0
                || rec.auto_renew_grants.is_empty()
            {
                return Ok(None);
            }
            Ok(Some(rec.auto_renew_grants.clone()))
        })
        .await
        .map_err(|err| anyhow::anyhow!("autorenew tracked snapshot task panicked: {err}"))??;
        match snap_opt {
            Some(list) => list,
            None => return Ok(report),
        }
    };

    // Lock-free pre-sync (C5): fetch latest Layer-0 state so a remote RevokeGrant,
    // RevokeDevice, or RotateOwner is ALWAYS seen before signing!
    let prepared_sync = {
        let _guard = store_lock.lock().await;
        let sd = state_dir.to_path_buf();
        tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let store = ClientStore::open(sd.clone())?;
            let keychain = open_hot_keychain(&sd)?;
            ops::prepare_pen_sync(
                &store,
                &keychain,
                &group_id.to_hex(),
                None,
                allow_insecure_http,
            )
        })
        .await
        .map_err(|err| anyhow::anyhow!("autorenew pre-sync prepare task panicked: {err}"))??
    };
    let fetched = ops::fetch_pen_sync_network_with_owner_fallback(&prepared_sync, || {
        let owner_vault = open_owner_vault_readonly(state_dir);
        match owner_vault.try_load_unattended(group_id) {
            Ok(OwnerKeyAccess::Unlocked(keys)) => Some(keys.sk_owner),
            Ok(OwnerKeyAccess::Absent | OwnerKeyAccess::Locked(_)) => None,
            Err(err) => {
                warn!(
                    group_id = %group_id.to_hex(),
                    %err,
                    "failed loading owner signing key for autorenew pre-sync owner fallback"
                );
                None
            }
        }
    })
    .await?;
    {
        let _guard = store_lock.lock().await;
        let sd = state_dir.to_path_buf();
        let should_stop = tokio::task::spawn_blocking(move || -> anyhow::Result<bool> {
            let mut store = ClientStore::open(sd.clone())?;
            let hot = open_hot_keychain(&sd)?;
            let owner = open_owner_vault(&sd)?;
            let (sync_out, _) = ops::apply_pen_sync_result_split(
                &mut store,
                &hot,
                &owner,
                &prepared_sync,
                fetched,
                false,
                false,
            )?;
            ops::log_sync_pending_notices_warn(&sync_out);
            Ok(sync_out.revoked
                || sync_out.frozen
                || sync_out.pending_delete
                || sync_out.registry_access_denied)
        })
        .await
        .map_err(|err| anyhow::anyhow!("autorenew pre-sync apply task panicked: {err}"))??;
        if should_stop {
            return Ok(report);
        }
    }

    enum EvalStep {
        Stop,
        Pruned,
        NotDue,
        SkippedIdleHost,
        NeedsOwnerUnlock,
        Skip,
        Ready(Box<PreparedRenewalOp>),
    }

    // Iterate over tracked grant IDs; re-read fresh disk state + Layer-0 log for each item.
    for orig_cand in tracked_snapshot {
        let step = {
            let _guard = store_lock.lock().await;
            let sd = state_dir.to_path_buf();
            let orig_grant_id = orig_cand.grant_id;
            tokio::task::spawn_blocking(move || -> anyhow::Result<EvalStep> {
                let mut store = ClientStore::open(sd.clone())?;
                let owner_vault = open_owner_vault_readonly(&sd);
                let Some(rec) = store.get_pen(&group_id).cloned() else {
                    return Ok(EvalStep::Stop);
                };
                let Some(cand) = rec
                    .auto_renew_grants
                    .iter()
                    .find(|g| g.grant_id == orig_grant_id)
                    .cloned()
                else {
                    // Already pruned during pre-sync!
                    return Ok(EvalStep::Pruned);
                };
                let Some(state) = store.load_pen_authority_log(&group_id)? else {
                    return Ok(EvalStep::Skip);
                };
                let dec = evaluate_candidate_under_lock(
                    &rec,
                    &state,
                    &owner_vault,
                    &cand,
                    Some(&sd),
                    now_unix,
                )?;
                match dec {
                    CandidateDecision::Prune { reason } => {
                        warn!(
                            group_id = %group_id.to_hex(),
                            grant_id = %cand.grant_id.to_hex(),
                            host_pubkey = %cand.host_pubkey.to_hex(),
                            reason,
                            "pruning ineligible local auto-renew grant without renewing"
                        );
                        let prune_gid = cand.grant_id;
                        store.mutate_pen_atomic(&group_id, |latest| {
                            latest.remove_auto_renew_for_grant(&prune_gid);
                            Ok(())
                        })?;
                        Ok(EvalStep::Pruned)
                    }
                    CandidateDecision::NotDue => Ok(EvalStep::NotDue),
                    CandidateDecision::SkippedIdleHost => Ok(EvalStep::SkippedIdleHost),
                    CandidateDecision::NeedsOwnerUnlock => {
                        info!(
                            group_id = %group_id.to_hex(),
                            pen = %rec.pen_slug,
                            grant_id = %cand.grant_id.to_hex(),
                            "CertGrant renewal deferred because owner key vault is locked; run `hogman grant renew --pen {}` to renew",
                            rec.pen_slug
                        );
                        Ok(EvalStep::NeedsOwnerUnlock)
                    }
                    CandidateDecision::Ready(prep) => {
                        store.persist_pending_op_if_pen_active(&prep.entry)?;
                        Ok(EvalStep::Ready(prep))
                    }
                }
            })
            .await
            .map_err(|err| anyhow::anyhow!("autorenew candidate eval task panicked: {err}"))??
        };
        let decision = match step {
            EvalStep::Stop => break,
            EvalStep::Pruned => {
                report.pruned += 1;
                continue;
            }
            EvalStep::NotDue => {
                report.skipped_not_due += 1;
                continue;
            }
            EvalStep::SkippedIdleHost => {
                report.skipped_idle_host += 1;
                continue;
            }
            EvalStep::NeedsOwnerUnlock => {
                report.needs_owner_unlock += 1;
                continue;
            }
            EvalStep::Skip => continue,
            EvalStep::Ready(prep) => prep,
        };

        // Network POST without holding `store_lock` (C5).
        let client = {
            let sd = state_dir.to_path_buf();
            let reg_url = decision.registry_url.clone();
            tokio::task::spawn_blocking(move || {
                RegistryClient::for_state_dir(&sd, reg_url, allow_insecure_http)
            })
            .await
            .map_err(|err| anyhow::anyhow!("autorenew client init task panicked: {err}"))??
        };
        let post_res = client
            .append_entry(&decision.signer_sk, &group_id, &decision.entry, None, &[])
            .await;

        match post_res {
            Ok(_) => {
                let audit_entry = AutoRenewAuditEntry {
                    timestamp_unix: now_unix,
                    old_grant_id: decision.old_grant_id,
                    new_grant_id: decision.new_grant_id,
                    host_pubkey: decision.host_pubkey,
                    scope_label: decision.scope_label.clone(),
                    expires_at_unix: decision.expires_at_unix,
                };
                let _guard = store_lock.lock().await;
                let sd = state_dir.to_path_buf();
                let audit_clone = audit_entry.clone();
                let _ = tokio::task::spawn_blocking(move || -> anyhow::Result<bool> {
                    let mut store = ClientStore::open(sd)?;
                    apply_committed_renewal_locally(
                        &mut store,
                        group_id,
                        *decision,
                        &audit_clone,
                        now_unix,
                    )
                })
                .await
                .map_err(|err| {
                    anyhow::anyhow!("autorenew commit persist task panicked: {err}")
                })??;
                info!(
                    group_id = %group_id.to_hex(),
                    old_grant_id = %audit_entry.old_grant_id.to_hex(),
                    new_grant_id = %audit_entry.new_grant_id.to_hex(),
                    host_pubkey = %audit_entry.host_pubkey.to_hex(),
                    scope = %audit_entry.scope_label,
                    expires_at_unix = audit_entry.expires_at_unix,
                    "auto-renewed Layer-0 ACME CertGrant"
                );
                report.renewed.push(audit_entry);
            }
            Err(err) => {
                let _guard = store_lock.lock().await;
                let sd = state_dir.to_path_buf();
                let pending_seq = decision.entry.body.seq;
                let old_grant_id = decision.old_grant_id;
                let _ = tokio::task::spawn_blocking(move || {
                    if let Ok(store) = ClientStore::open(sd) {
                        let _ = store.clear_pending_op(&group_id, pending_seq);
                    }
                })
                .await;
                debug!(
                    group_id = %group_id.to_hex(),
                    old_grant_id = %old_grant_id.to_hex(),
                    %err,
                    "auto-renew append_entry failed; will retry on next reconcile tick"
                );
            }
        }
    }

    Ok(report)
}
