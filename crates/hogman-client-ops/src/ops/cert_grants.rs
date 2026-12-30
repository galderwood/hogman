//! Reusable Layer-0 ACME `CertGrant` operations shared between `hogman` CLI commands
//! and `hogman vt100`.

use anyhow::bail;
use serde::Serialize;

use hogman_dag::{
    DirectorySnapshot, Ed25519PublicKey, GrantId, GroupId, IssueCertGrantOp, LogOp,
    PROTOCOL_VERSION, RevokeGrantOp, SigAlg, UnsignedLogEntry, sign_acme_root_grant,
};

use crate::state::{
    AutoRenewAuditEntry, AutoRenewGrantRecord, AutoRenewScope, ClientStore, HotKeychainStore,
    OwnerKeyVaultStore, PenLifecycleStatus,
};

use super::directory::load_or_hydrate_directory;
use super::resolve::{PenTarget, ResolveDeviceOpts, resolve_single_device};
use super::sync::sync_owner_log_or_local;
use super::{load_owner_secret_key, resolve_pen, unix_now_secs};

/// Default TTL in days for automatically issued server `CertGrant` entries.
pub const AUTO_SERVER_CERT_GRANT_TTL_DAYS: i64 = 90;

/// Result of issuing a Layer-0 ACME `CertGrant`.
#[derive(Debug, Clone, Serialize)]
pub struct IssueCertGrantOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub grant_id: GrantId,
    pub host_pubkey: Ed25519PublicKey,
    pub signer_pubkey: Ed25519PublicKey,
    pub owner_epoch: u64,
    pub expires_at_unix: i64,
    pub entry_seq: u64,
    pub registry_synced: bool,
    pub auto_renew_enabled: bool,
}

/// Result of revoking a Layer-0 ACME `CertGrant` (`RevokeGrant`).
#[derive(Debug, Clone, Serialize)]
pub struct RevokeCertGrantOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub grant_id: GrantId,
    pub host_pubkey: Ed25519PublicKey,
    pub signer_pubkey: Ed25519PublicKey,
    pub entry_seq: u64,
    pub registry_synced: bool,
}

/// Resolved server + certificate scope preview printed before signing `issue-grant`.
#[derive(Debug, Clone)]
pub struct IssueGrantTargetPreview {
    pub pen_slug: String,
    pub pen_apex: String,
    pub host_pubkey: Ed25519PublicKey,
    pub handle: Option<String>,
    pub device_name: Option<String>,
    pub fingerprint: String,
    pub cert_scope_pattern: String,
}

/// Resolves the target server (`<handle|machine|64hex>`) and certificate scope pattern
/// before signing `hogman issue-grant`.
pub async fn prepare_issue_grant_target(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    pen_target: &PenTarget,
    server_query: &str,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<IssueGrantTargetPreview> {
    let rec = resolve_pen(store, &pen_target.pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(owner, rec.group_id)?;
    let (state, client_opt) =
        sync_owner_log_or_local(store, &rec, &sk_owner, allow_insecure_http, offline).await?;
    let hydrated_opt = match load_or_hydrate_directory(
        store,
        hot,
        &state,
        client_opt.as_ref(),
        &sk_owner,
    )
    .await
    {
        Ok(h) => Some(h),
        Err(err) => {
            tracing::warn!(
                pen = %rec.pen_slug,
                %err,
                "directory hydration failed while preparing issue-grant target; falling back to cached directory"
            );
            None
        }
    };
    let empty_dir = DirectorySnapshot {
        pen_slug: rec.pen_slug.clone(),
        ..Default::default()
    };
    let dir_ref = hydrated_opt
        .as_ref()
        .map(|h| &h.snapshot)
        .or(rec.directory.as_ref())
        .unwrap_or(&empty_dir);
    let cand = resolve_single_device(
        &state,
        dir_ref,
        server_query,
        ResolveDeviceOpts {
            require_host: true,
            exclude_device: None,
        },
    )?;
    let cert_scope_pattern = format!("*.{}", rec.pen_apex);
    Ok(IssueGrantTargetPreview {
        pen_slug: rec.pen_slug,
        pen_apex: rec.pen_apex,
        host_pubkey: cand.device_pubkey,
        handle: cand.handle,
        device_name: cand.device_name,
        fingerprint: cand.fingerprint,
        cert_scope_pattern,
    })
}

/// Issues a Layer-0 ACME `CertGrant` with zero-CBOR `ns1` attestation.
///
/// Resolves `server_query` (`<handle|machine|64-hex>`) strictly against Layer-0 active hosts
/// and records a local-only `0600` [`AutoRenewGrantRecord`] ONLY when opt-in `auto_renew == true`
/// (preserving exact `ttl_days` `1..=90` so renewals never widen short explicit grants).
#[allow(clippy::too_many_arguments)]
pub async fn issue_cert_grant(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    pen_target: &PenTarget,
    server_query: &str,
    ttl_days: u64,
    auto_renew: bool,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<IssueCertGrantOutcome> {
    if !(1..=90).contains(&ttl_days) {
        bail!("--ttl-days must be between 1 and 90 (got {ttl_days})");
    }

    let rec = resolve_pen(store, &pen_target.pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(owner, rec.group_id)?;

    let (mut state, client_opt) =
        sync_owner_log_or_local(store, &rec, &sk_owner, allow_insecure_http, offline).await?;
    if state.is_frozen() {
        bail!(
            "pen '{}' is frozen due to a security conflict; run `hogman recover --pen {}` with your 24-word recovery phrase",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    if sk_owner.public_key() != state.pk_owner() {
        bail!(
            "issuing a host certificate grant is an owner-only action for pen '{}'; run this command on your owner device (or recover ownership with `hogman recover --pen {}`)",
            rec.pen_slug,
            rec.pen_slug
        );
    }

    let hydrated_opt = match load_or_hydrate_directory(
        store,
        hot,
        &state,
        client_opt.as_ref(),
        &sk_owner,
    )
    .await
    {
        Ok(h) => Some(h),
        Err(err) => {
            tracing::warn!(
                pen = %rec.pen_slug,
                %err,
                "directory hydration failed while issuing CertGrant; falling back to cached directory"
            );
            None
        }
    };
    let empty_dir = DirectorySnapshot {
        pen_slug: rec.pen_slug.clone(),
        ..Default::default()
    };
    let dir_ref = hydrated_opt
        .as_ref()
        .map(|h| &h.snapshot)
        .or(rec.directory.as_ref())
        .unwrap_or(&empty_dir);

    let host_cand = resolve_single_device(
        &state,
        dir_ref,
        server_query,
        ResolveDeviceOpts {
            require_host: true,
            exclude_device: None,
        },
    )?;
    let host_pk = host_cand.device_pubkey;

    let grant_id = GrantId::generate()?;
    let now_unix = unix_now_secs();
    let expires_at_unix = now_unix
        .checked_add((ttl_days as i64).saturating_mul(86_400))
        .ok_or_else(|| anyhow::anyhow!("grant expiry timestamp overflow"))?;

    let ns1_grant_sig = sign_acme_root_grant(
        &sk_owner,
        &rec.group_id,
        state.owner_epoch(),
        &grant_id,
        &host_pk,
        expires_at_unix,
    );

    let next_seq = state.head_seq() + 1;
    let entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: rec.group_id,
        seq: next_seq,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id,
            host_pubkey: host_pk,
            expires_at_unix,
            ns1_grant_sig,
        }),
    }
    .sign(&sk_owner)?;

    state.apply_entry(entry.clone(), None)?;
    store.persist_pending_op_if_pen_active(&entry)?;
    let mut registry_synced = false;
    if let Some(client) = client_opt {
        client
            .append_entry(&sk_owner, &rec.group_id, &entry, None, &[])
            .await?;
        store.clear_pending_op(&rec.group_id, entry.body.seq)?;
        registry_synced = true;
    }

    let auto_renew_enabled = auto_renew;
    store.mutate_pen_with_locked_post_commit(
        &rec.group_id,
        Some(&state),
        |updated_rec| {
            updated_rec.record_verified_authority_head(&state);
            updated_rec.owner_epoch = state.owner_epoch();
            if let Some(hydrated) = hydrated_opt
                && (updated_rec.owner_epoch, updated_rec.gmk_epoch)
                    == (state.owner_epoch(), state.gmk_epoch())
                && hydrated.dir_seq >= updated_rec.directory_seq
            {
                updated_rec.directory = Some(hydrated.snapshot);
                updated_rec.directory_seq = hydrated.dir_seq;
            }
            if auto_renew_enabled {
                updated_rec.record_auto_renew_grant(AutoRenewGrantRecord {
                    grant_id,
                    host_pubkey: host_pk,
                    scope: AutoRenewScope::RootPen,
                    ttl_days,
                    last_renewed_at_unix: now_unix,
                    expires_at_unix,
                });
            }
            Ok(())
        },
        |_, _| Ok(()),
    )?;

    Ok(IssueCertGrantOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        grant_id,
        host_pubkey: host_pk,
        signer_pubkey: sk_owner.public_key(),
        owner_epoch: state.owner_epoch(),
        expires_at_unix,
        entry_seq: entry.body.seq,
        registry_synced,
        auto_renew_enabled,
    })
}

/// Revokes a Layer-0 ACME `CertGrant` (`RevokeGrantOp`) and removes any matching entry from
/// the local `0600` `auto_renew_grants` list.
pub async fn revoke_cert_grant(
    store: &mut ClientStore,
    owner: &dyn OwnerKeyVaultStore,
    pen_or_slug: &str,
    grant_id_hex: &str,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<RevokeCertGrantOutcome> {
    let grant_id = GrantId::from_hex(grant_id_hex)?;
    let rec = resolve_pen(store, pen_or_slug)?.clone();
    let sk_owner = load_owner_secret_key(owner, rec.group_id)?;

    let (mut state, client_opt) =
        sync_owner_log_or_local(store, &rec, &sk_owner, allow_insecure_http, offline).await?;
    if state.is_frozen() {
        bail!(
            "pen '{}' is frozen due to a security conflict; run `hogman recover --pen {}` with your 24-word recovery phrase",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    if sk_owner.public_key() != state.pk_owner() {
        bail!(
            "revoking a host certificate grant is an owner-only action for pen '{}'; run this command on your owner device (or recover ownership with `hogman recover --pen {}`)",
            rec.pen_slug,
            rec.pen_slug
        );
    }

    let existing = state
        .active_grants()
        .get(&grant_id)
        .cloned()
        .ok_or_else(|| {
            anyhow::anyhow!(
                "grant {} is not an active host certificate grant in pen '{}'",
                grant_id.to_hex(),
                rec.pen_slug
            )
        })?;

    let entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: rec.group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::RevokeGrant(RevokeGrantOp { grant_id }),
    }
    .sign(&sk_owner)?;

    state.apply_entry(entry.clone(), None)?;
    store.persist_pending_op_if_pen_active(&entry)?;
    let mut registry_synced = false;
    if let Some(client) = client_opt {
        client
            .append_entry(&sk_owner, &rec.group_id, &entry, None, &[])
            .await?;
        store.clear_pending_op(&rec.group_id, entry.body.seq)?;
        registry_synced = true;
    }

    store.mutate_pen_with_locked_post_commit(
        &rec.group_id,
        Some(&state),
        |updated_rec| {
            updated_rec.record_verified_authority_head(&state);
            updated_rec.owner_epoch = state.owner_epoch();
            updated_rec.remove_auto_renew_for_grant(&grant_id);
            Ok(())
        },
        |_, _| Ok(()),
    )?;

    Ok(RevokeCertGrantOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        grant_id,
        host_pubkey: existing.host_pubkey,
        signer_pubkey: sk_owner.public_key(),
        entry_seq: entry.body.seq,
        registry_synced,
    })
}

/// Single renewed host `CertGrant` recorded by [`renew_due_cert_grants`].
#[derive(Debug, Clone, Serialize)]
pub struct RenewedCertGrantItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_grant_id: Option<GrantId>,
    pub new_grant_id: GrantId,
    pub host_pubkey: Ed25519PublicKey,
    pub ttl_days: u64,
    pub expires_at_unix: i64,
    pub entry_seq: u64,
    pub from_auto_renew: bool,
}

/// Result of interactive owner `CertGrant` renewal (`hogman grant renew`).
#[derive(Debug, Clone, Serialize)]
pub struct RenewCertGrantsOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub renewed: Vec<RenewedCertGrantItem>,
    pub pruned: usize,
    pub skipped_not_due: usize,
    pub registry_synced: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_remaining_secs: Option<i64>,
}

/// Interactively renews all due host `CertGrant`s in `pen_or_slug` (both tracked local
/// `auto_renew_grants` entries within their `max(ttl / 3, 1h)` window and any active host whose
/// best covering grant expires within `<= 30 days`), pruning ineligible tracked entries.
pub async fn renew_due_cert_grants(
    store: &mut ClientStore,
    owner: &dyn OwnerKeyVaultStore,
    pen_or_slug: &str,
    offline: bool,
    allow_insecure_http: bool,
    now_unix: i64,
) -> anyhow::Result<RenewCertGrantsOutcome> {
    use std::collections::{BTreeMap, BTreeSet};

    const UNTRACKED_RENEW_THRESHOLD_SECS: i64 = 30 * 86_400;

    let rec = resolve_pen(store, pen_or_slug)?.clone();
    if !matches!(rec.status, PenLifecycleStatus::Active) {
        bail!(
            "pen '{}' is not active; cannot renew host certificate grants",
            rec.pen_slug
        );
    }
    let sk_owner = load_owner_secret_key(owner, rec.group_id)?;
    let (mut state, client_opt) =
        sync_owner_log_or_local(store, &rec, &sk_owner, allow_insecure_http, offline).await?;
    if state.is_frozen() {
        bail!(
            "pen '{}' is frozen due to a security conflict; run `hogman recover --pen {}` with your 24-word recovery phrase",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    if state.is_pending_delete() {
        bail!("pen '{}' is pending deletion", rec.pen_slug);
    }
    if sk_owner.public_key() != state.pk_owner() {
        bail!(
            "renewing host certificate grants is an owner-only action for pen '{}'; run this command on your owner device (or recover ownership with `hogman recover --pen {}`)",
            rec.pen_slug,
            rec.pen_slug
        );
    }

    let tracked_list = store
        .get_pen(&rec.group_id)
        .map(|r| r.auto_renew_grants.clone())
        .unwrap_or_default();

    let mut renewed = Vec::new();
    let mut renewed_hosts = BTreeSet::new();
    let mut pruned = 0usize;
    let mut skipped_not_due = 0usize;
    let mut any_registry_synced = false;

    // Pass 1: evaluate tracked `auto_renew_grants` using the same fail-closed window, TTL,
    // and active-HTTPS-only eligibility rules as `daemon/autorenew.rs` (`RT-6`).
    let rec_snapshot = store
        .get_pen(&rec.group_id)
        .cloned()
        .unwrap_or_else(|| rec.clone());
    for cand in tracked_list {
        let live_grant = state.active_grants().get(&cand.grant_id).cloned();
        let eligible = state.is_host_active(&cand.host_pubkey)
            && !state.revoked_grants().contains(&cand.grant_id)
            && live_grant
                .as_ref()
                .is_some_and(|g| state.is_grant_valid(g) && g.host_pubkey == cand.host_pubkey);
        if !eligible {
            let prune_gid = cand.grant_id;
            store.mutate_pen_atomic(&rec.group_id, |latest| {
                latest.remove_auto_renew_for_grant(&prune_gid);
                Ok(())
            })?;
            pruned += 1;
            continue;
        }
        let live_grant = live_grant.expect("checked eligible above");
        if !super::share_resolve::host_has_active_https_shares(
            &rec_snapshot,
            Some(store.root_dir()),
            &cand.host_pubkey,
        ) {
            if live_grant.expires_at_unix <= now_unix {
                let prune_gid = cand.grant_id;
                store.mutate_pen_atomic(&rec.group_id, |latest| {
                    latest.remove_auto_renew_for_grant(&prune_gid);
                    Ok(())
                })?;
                pruned += 1;
            } else {
                skipped_not_due += 1;
            }
            continue;
        }
        let ttl_days = cand.ttl_days.clamp(1, AUTO_SERVER_CERT_GRANT_TTL_DAYS as u64);
        let ttl_secs = (ttl_days as i64).saturating_mul(86_400);
        let renew_window_secs = (ttl_secs / 3).max(3_600);
        let remaining = live_grant.expires_at_unix.saturating_sub(now_unix);
        if remaining > renew_window_secs {
            skipped_not_due += 1;
            continue;
        }

        let new_grant_id = GrantId::generate()?;
        let new_expires_at = now_unix
            .checked_add(ttl_secs)
            .ok_or_else(|| anyhow::anyhow!("host certificate grant expiry timestamp overflow"))?;
        let ns1_grant_sig = sign_acme_root_grant(
            &sk_owner,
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
            author: sk_owner.public_key(),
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
        .sign(&sk_owner)?;

        let mut next_state = state.clone();
        next_state.apply_entry(entry.clone(), None)?;
        store.persist_pending_op_if_pen_active(&entry)?;
        if let Some(ref client) = client_opt {
            client
                .append_entry(&sk_owner, &rec.group_id, &entry, None, &[])
                .await?;
            store.clear_pending_op(&rec.group_id, entry.body.seq)?;
            any_registry_synced = true;
        }
        state = next_state;

        let audit_entry = AutoRenewAuditEntry {
            timestamp_unix: now_unix,
            old_grant_id: cand.grant_id,
            new_grant_id,
            host_pubkey: cand.host_pubkey,
            scope_label: "root".to_owned(),
            expires_at_unix: new_expires_at,
        };
        let old_grant_id = cand.grant_id;
        let host_pubkey = cand.host_pubkey;
        let scope = cand.scope.clone();
        store.mutate_pen_with_locked_post_commit(
            &rec.group_id,
            Some(&state),
            |updated_rec| {
                updated_rec.record_verified_authority_head(&state);
                updated_rec.owner_epoch = state.owner_epoch();
                updated_rec.remove_auto_renew_for_grant(&old_grant_id);
                updated_rec.record_auto_renew_grant(AutoRenewGrantRecord {
                    grant_id: new_grant_id,
                    host_pubkey,
                    scope: scope.clone(),
                    ttl_days,
                    last_renewed_at_unix: now_unix,
                    expires_at_unix: new_expires_at,
                });
                updated_rec.push_auto_renew_audit(audit_entry.clone());
                Ok(())
            },
            |_, _| Ok(()),
        )?;

        renewed_hosts.insert(host_pubkey);
        renewed.push(RenewedCertGrantItem {
            old_grant_id: Some(old_grant_id),
            new_grant_id,
            host_pubkey,
            ttl_days,
            expires_at_unix: new_expires_at,
            entry_seq: entry.body.seq,
            from_auto_renew: true,
        });
    }

    // Pass 2: renew any remaining active HTTPS host whose best covering grant expires within
    // <= 30d (for example, hosts whose grant was issued manually or recovered on a new machine).
    // Strictly skips idle hosts with zero active HTTPS shares (`v0.2.15` §3.3 / `RT-6`).
    let rec_for_pass2 = store
        .get_pen(&rec.group_id)
        .cloned()
        .unwrap_or_else(|| rec.clone());
    let mut best_by_host: BTreeMap<Ed25519PublicKey, (GrantId, i64)> = BTreeMap::new();
    for (_, grant) in state.effective_active_grants() {
        if !super::share_resolve::host_has_active_https_shares(
            &rec_for_pass2,
            Some(store.root_dir()),
            &grant.host_pubkey,
        ) {
            continue;
        }
        match best_by_host.get(&grant.host_pubkey) {
            Some(&(_, prev_exp)) if prev_exp >= grant.expires_at_unix => {}
            _ => {
                best_by_host.insert(grant.host_pubkey, (grant.grant_id, grant.expires_at_unix));
            }
        }
    }
    for (host_pubkey, (best_gid, best_exp)) in best_by_host {
        if renewed_hosts.contains(&host_pubkey) {
            continue;
        }
        if best_exp.saturating_sub(now_unix) > UNTRACKED_RENEW_THRESHOLD_SECS {
            continue;
        }
        let ttl_days = AUTO_SERVER_CERT_GRANT_TTL_DAYS as u64;
        let ttl_secs = (ttl_days as i64).saturating_mul(86_400);
        let new_grant_id = GrantId::generate()?;
        let new_expires_at = now_unix
            .checked_add(ttl_secs)
            .ok_or_else(|| anyhow::anyhow!("host certificate grant expiry timestamp overflow"))?;
        let ns1_grant_sig = sign_acme_root_grant(
            &sk_owner,
            &rec.group_id,
            state.owner_epoch(),
            &new_grant_id,
            &host_pubkey,
            new_expires_at,
        );
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: rec.group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: state.owner_epoch(),
            recovery_epoch: state.recovery_epoch(),
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id: new_grant_id,
                host_pubkey,
                expires_at_unix: new_expires_at,
                ns1_grant_sig,
            }),
        }
        .sign(&sk_owner)?;

        let mut next_state = state.clone();
        next_state.apply_entry(entry.clone(), None)?;
        store.persist_pending_op_if_pen_active(&entry)?;
        if let Some(ref client) = client_opt {
            client
                .append_entry(&sk_owner, &rec.group_id, &entry, None, &[])
                .await?;
            store.clear_pending_op(&rec.group_id, entry.body.seq)?;
            any_registry_synced = true;
        }
        state = next_state;

        store.mutate_pen_with_locked_post_commit(
            &rec.group_id,
            Some(&state),
            |updated_rec| {
                updated_rec.record_verified_authority_head(&state);
                updated_rec.owner_epoch = state.owner_epoch();
                Ok(())
            },
            |_, _| Ok(()),
        )?;

        renewed_hosts.insert(host_pubkey);
        renewed.push(RenewedCertGrantItem {
            old_grant_id: Some(best_gid),
            new_grant_id,
            host_pubkey,
            ttl_days,
            expires_at_unix: new_expires_at,
            entry_seq: entry.body.seq,
            from_auto_renew: false,
        });
    }

    // Recompute earliest remaining lifetime across all active HTTPS hosts after renewals.
    let rec_final = store
        .get_pen(&rec.group_id)
        .cloned()
        .unwrap_or_else(|| rec.clone());
    let mut final_best: BTreeMap<Ed25519PublicKey, i64> = BTreeMap::new();
    for (_, grant) in state.effective_active_grants() {
        if !super::share_resolve::host_has_active_https_shares(
            &rec_final,
            Some(store.root_dir()),
            &grant.host_pubkey,
        ) {
            continue;
        }
        final_best
            .entry(grant.host_pubkey)
            .and_modify(|exp| {
                if grant.expires_at_unix > *exp {
                    *exp = grant.expires_at_unix;
                }
            })
            .or_insert(grant.expires_at_unix);
    }
    let earliest_remaining_secs = final_best
        .values()
        .map(|exp| exp.saturating_sub(now_unix))
        .min();

    Ok(RenewCertGrantsOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        renewed,
        pruned,
        skipped_not_due,
        registry_synced: any_registry_synced || (client_opt.is_some() && renewed_hosts.is_empty()),
        earliest_remaining_secs,
    })
}
