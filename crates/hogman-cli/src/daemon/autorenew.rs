//! Owner and `SubPenAdmin` local-only `0600` automatic `CertGrant` renewal (`#4416`, `#4433` #4)
//! and `<= 14d` expiry warning discovery for Admin UI snapshots and `hogman doctor`.
//!
//! Guardrails enforced fail-closed on EVERY renewal:
//! 1. Reads ONLY local `0600` `rec.auto_renew_grants` (NEVER populated from registry or Admin UI).
//! 2. Renews ONLY when remaining lifetime is `<= max(ttl / 3, 1 hour)` (exact `30d` for a `90d`
//!    grant; `2d 8h` for a `7d` grant — never immediately due on the first tick).
//! 3. Syncs & re-verifies Layer-0 `AuthorityState` before signing (and re-checks under `store_lock`
//!    per `C5`): pen active & not frozen/quarantined, `state.is_host_active`, grant still active
//!    and unrevoked, exact scope & `dns_scope_commit` match, and signer still holds authority
//!    (`pk_owner` for `RootPen`; `pk_owner` or active `SubPenAdmin` for exact `subpen_id`).
//! 4. Issues an IDENTICAL narrow `IssueCertGrantOp` preserving the original `ttl_days` (`1..=90`)
//!    (never widens scope, never adds a host, never widens a short TTL to 90 days).
//! 5. Prunes revoked/demoted/unauthorized tracked grants instead of renewing.
//! 6. Records every renewal in `rec.auto_renew_audit` and emits a structured `tracing::info!` line.

use std::collections::BTreeMap;
use std::path::Path;

use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use hogman_dag::{
    AuthorityState, CertGrantScope, Ed25519PublicKey, GrantId, GroupId, IssueCertGrantOp, LogOp,
    PROTOCOL_VERSION, SigAlg, SubPenId, UnsignedLogEntry, compute_dns_scope_commit,
    derive_pen_transport_key, sign_acme_root_grant, sign_acme_subpen_grant,
};

use crate::ops;
use crate::registry_client::RegistryClient;
use crate::state::{
    AutoRenewAuditEntry, AutoRenewGrantRecord, AutoRenewScope, ClientStore, KeychainStore,
    LocalFileKeychain, PenClientRecord, PenLifecycleStatus,
};

/// Default renewal trigger window for a 90-day tracked grant (`<= 30 days`, i.e. `1/3` of TTL).
pub const AUTO_RENEW_THRESHOLD_SECS: i64 = 30 * 86_400;

/// Default renewal TTL for automatic server `CertGrant`s (`90 days`).
pub const AUTO_RENEW_TTL_DAYS: i64 = 90;

/// Surface expiry warnings in Admin UI snapshots and `hogman doctor` when `<= 14 days` remain.
pub const EXPIRING_GRANT_WARN_THRESHOLD_SECS: i64 = 14 * 86_400;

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
}

/// Inspects `state.active_grants()` for active hosts (`state.is_host_active`) and returns one
/// warning per `(host_pubkey, scope)` whose latest non-revoked grant expires within `<= 14 days`.
///
/// Grouping by `(host_pubkey, scope)` prevents false warnings during normal overlapping renewal
/// windows where a host already holds a fresh 90-day grant alongside a soon-expiring prior grant.
pub fn collect_expiring_cert_grants(
    state: &AuthorityState,
    rec: &PenClientRecord,
    now_unix: i64,
) -> Vec<ExpiringCertGrantInfo> {
    if state.is_frozen()
        || state.is_pending_delete()
        || rec.is_quarantined()
        || rec.is_pending_delete()
    {
        return Vec::new();
    }

    let mut best_by_scope: BTreeMap<(Ed25519PublicKey, Option<SubPenId>), (GrantId, i64)> =
        BTreeMap::new();
    for (_, grant) in state.effective_active_grants() {
        let sp_opt = match &grant.scope {
            CertGrantScope::RootPen => None,
            CertGrantScope::SubPen {
                subpen_id,
                dns_scope_commit,
            } => {
                if !state
                    .subpen_commits()
                    .get(subpen_id)
                    .is_some_and(|expected| expected.ct_eq(dns_scope_commit))
                {
                    continue;
                }
                Some(*subpen_id)
            }
        };
        let key = (grant.host_pubkey, sp_opt);
        match best_by_scope.get(&key) {
            Some(&(_, prev_exp)) if prev_exp >= grant.expires_at_unix => {}
            _ => {
                best_by_scope.insert(key, (grant.grant_id, grant.expires_at_unix));
            }
        }
    }

    let mut out = Vec::new();
    for ((host_pubkey, sp_opt), (grant_id, expires_at_unix)) in best_by_scope {
        let remaining_secs = expires_at_unix.saturating_sub(now_unix);
        if remaining_secs <= EXPIRING_GRANT_WARN_THRESHOLD_SECS {
            let scope_label = match sp_opt {
                None => "root".to_owned(),
                Some(sp_id) => {
                    let slug = rec
                        .directory
                        .as_ref()
                        .and_then(|d| d.subpens.get(&sp_id))
                        .map(|p| p.slug.clone())
                        .unwrap_or_else(|| sp_id.to_hex()[..12].to_owned());
                    format!("subpen:{slug}")
                }
            };
            out.push(ExpiringCertGrantInfo {
                grant_id,
                host_pubkey,
                scope_label,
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
    Prune { reason: &'static str },
    Ready(Box<PreparedRenewalOp>),
}

pub(super) fn evaluate_candidate_under_lock(
    rec: &PenClientRecord,
    state: &AuthorityState,
    keychain: &dyn KeychainStore,
    cand: &AutoRenewGrantRecord,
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

    let owner_sk_opt = ops::load_owner_secret_key(keychain, rec.group_id)
        .ok()
        .filter(|sk| sk.public_key() == state.pk_owner());
    let master_seed = ops::load_master_seed_readonly(keychain)?;
    let device_sk = derive_pen_transport_key(&master_seed, &rec.group_id);

    let (expected_scope, scope_label, signer_sk) = match &cand.scope {
        AutoRenewScope::RootPen => {
            if !matches!(live_grant.scope, CertGrantScope::RootPen) {
                return Ok(CandidateDecision::Prune {
                    reason: "grant scope mismatch against Layer-0 RootPen",
                });
            }
            let Some(sk_owner) = owner_sk_opt else {
                return Ok(CandidateDecision::Prune {
                    reason: "local key is no longer active pk_owner for RootPen renewal",
                });
            };
            (CertGrantScope::RootPen, "root".to_owned(), sk_owner)
        }
        AutoRenewScope::SubPen {
            subpen_id,
            subpen_slug,
            scope_salt,
        } => {
            let Ok(commit) = compute_dns_scope_commit(&rec.group_id, subpen_slug, scope_salt)
            else {
                return Ok(CandidateDecision::Prune {
                    reason: "failed computing Sub-Pen dns_scope_commit",
                });
            };
            let scope_matches = matches!(
                live_grant.scope,
                CertGrantScope::SubPen {
                    subpen_id: g_sp,
                    dns_scope_commit: g_commit,
                } if g_sp == *subpen_id && g_commit.ct_eq(&commit)
            );
            let commit_active = state
                .subpen_commits()
                .get(subpen_id)
                .is_some_and(|c| c.ct_eq(&commit));
            if !scope_matches || !commit_active {
                return Ok(CandidateDecision::Prune {
                    reason: "Sub-Pen commitment or grant scope no longer active in Layer-0",
                });
            }
            let signer = if let Some(sk_owner) = owner_sk_opt {
                sk_owner
            } else if state.is_subpen_admin_active(&device_sk.public_key(), subpen_id) {
                device_sk
            } else {
                return Ok(CandidateDecision::Prune {
                    reason: "local key is no longer active pk_owner or SubPenAdmin for this Sub-Pen",
                });
            };
            (
                CertGrantScope::SubPen {
                    subpen_id: *subpen_id,
                    dns_scope_commit: commit,
                },
                format!("subpen:{subpen_slug}"),
                signer,
            )
        }
    };

    let ttl_days = cand.ttl_days.clamp(1, AUTO_RENEW_TTL_DAYS as u64);
    let ttl_secs = (ttl_days as i64).saturating_mul(86_400);
    let renew_window_secs = (ttl_secs / 3).max(3_600);
    let remaining = live_grant.expires_at_unix.saturating_sub(now_unix);
    if remaining > renew_window_secs {
        return Ok(CandidateDecision::NotDue);
    }

    let new_grant_id = GrantId::generate()?;
    let new_expires_at = now_unix
        .checked_add(ttl_secs)
        .ok_or_else(|| anyhow::anyhow!("auto-renew expires_at_unix overflow"))?;
    let ns1_grant_sig = match &expected_scope {
        CertGrantScope::RootPen => sign_acme_root_grant(
            &signer_sk,
            &rec.group_id,
            state.owner_epoch(),
            &new_grant_id,
            &cand.host_pubkey,
            new_expires_at,
        ),
        CertGrantScope::SubPen {
            dns_scope_commit, ..
        } => sign_acme_subpen_grant(
            &signer_sk,
            &rec.group_id,
            state.owner_epoch(),
            &new_grant_id,
            &cand.host_pubkey,
            dns_scope_commit,
            new_expires_at,
        ),
    };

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
            scope: expected_scope,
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
        let store = ClientStore::open(state_dir.to_path_buf())?;
        let Some(rec) = store.get_pen(&group_id) else {
            return Ok(report);
        };
        if !matches!(rec.status, PenLifecycleStatus::Active) || rec.head_seq == 0 {
            return Ok(report);
        }
        if rec.auto_renew_grants.is_empty() {
            return Ok(report);
        }
        rec.auto_renew_grants.clone()
    };

    // Lock-free pre-sync (C5): fetch latest Layer-0 state so a remote RevokeGrant,
    // RevokeDevice, RotateOwner, or RevokeSubPenAdmin is ALWAYS seen before signing!
    let prepared_sync = {
        let _guard = store_lock.lock().await;
        let store = ClientStore::open(state_dir.to_path_buf())?;
        let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
        ops::prepare_pen_sync(
            &store,
            &keychain,
            &group_id.to_hex(),
            None,
            allow_insecure_http,
        )?
    };
    let fetched = ops::fetch_pen_sync_network(&prepared_sync).await?;
    {
        let _guard = store_lock.lock().await;
        let mut store = ClientStore::open(state_dir.to_path_buf())?;
        let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
        let (sync_out, _) = ops::apply_pen_sync_result(
            &mut store,
            &keychain,
            &prepared_sync,
            fetched,
            false,
            false,
        )?;
        ops::log_sync_pending_notices_warn(&sync_out);
        if sync_out.revoked
            || sync_out.frozen
            || sync_out.pending_delete
            || sync_out.registry_access_denied
        {
            return Ok(report);
        }
    }

    // Iterate over tracked grant IDs; re-read fresh disk state + Layer-0 log for each item.
    for orig_cand in tracked_snapshot {
        let decision = {
            let _guard = store_lock.lock().await;
            let mut store = ClientStore::open(state_dir.to_path_buf())?;
            let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
            let Some(rec) = store.get_pen(&group_id).cloned() else {
                break;
            };
            let Some(cand) = rec
                .auto_renew_grants
                .iter()
                .find(|g| g.grant_id == orig_cand.grant_id)
                .cloned()
            else {
                // Already pruned during pre-sync!
                report.pruned += 1;
                continue;
            };
            let Some(state) = store.load_pen_authority_log(&group_id)? else {
                continue;
            };
            let dec = evaluate_candidate_under_lock(&rec, &state, &keychain, &cand, now_unix)?;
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
                    report.pruned += 1;
                    continue;
                }
                CandidateDecision::NotDue => {
                    report.skipped_not_due += 1;
                    continue;
                }
                CandidateDecision::Ready(prep) => {
                    store.persist_pending_op_if_pen_active(&prep.entry)?;
                    prep
                }
            }
        };

        // Network POST without holding `store_lock` (C5).
        let client = RegistryClient::for_state_dir(
            state_dir,
            decision.registry_url.clone(),
            allow_insecure_http,
        )?;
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
                let mut store = ClientStore::open(state_dir.to_path_buf())?;
                let _ = apply_committed_renewal_locally(
                    &mut store,
                    group_id,
                    *decision,
                    &audit_entry,
                    now_unix,
                )?;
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
                if let Ok(store) = ClientStore::open(state_dir.to_path_buf()) {
                    let _ = store.clear_pending_op(&group_id, decision.entry.body.seq);
                }
                debug!(
                    group_id = %group_id.to_hex(),
                    old_grant_id = %decision.old_grant_id.to_hex(),
                    %err,
                    "auto-renew append_entry failed; will retry on next reconcile tick"
                );
            }
        }
    }

    Ok(report)
}
