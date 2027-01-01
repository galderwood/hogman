//! Reusable Layer-0 ACME `CertGrant` operations shared between `hogman` CLI commands
//! and `hogman vt100`.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::bail;
use serde::Serialize;

use hogman_dag::{
    AuthorityState, DirectorySnapshot, Ed25519PublicKey, GrantId, GroupId, IssueCertGrantOp, LogOp,
    PROTOCOL_VERSION, RevokeGrantOp, SigAlg, UnsignedLogEntry, sign_acme_root_grant,
};

use crate::state::{
    ClientStore, HotKeychainStore, OwnerKeyVaultStore, PenClientRecord, PenLifecycleStatus,
};

use super::directory::load_or_hydrate_directory;
use super::resolve::{PenTarget, ResolveDeviceOpts, resolve_single_device};
use super::sync::sync_owner_log_or_local;
use super::{load_owner_secret_key, resolve_pen, unix_now_secs};

/// Default TTL in days for server `CertGrant` entries (`90 days`).
pub const AUTO_SERVER_CERT_GRANT_TTL_DAYS: i64 = 90;

/// Renewal eligibility window for `hogman grant renew` (`<= 30 days`).
pub const RENEW_GRANT_THRESHOLD_SECS: i64 = 30 * 86_400;

/// Surface expiry warnings in `hogman vt100`, `hogman status`, and `hogman doctor` when
/// `<= 14 days` remain.
pub const EXPIRING_GRANT_WARN_THRESHOLD_SECS: i64 = 14 * 86_400;

/// Escalate expiring `CertGrant`s on password-sealed active-owner pens to a failure in
/// `hogman doctor` and `hogman status` when `< 7 days` remain (`#6063`).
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

/// Inspects `state.effective_active_grants()` for active hosts (`state.is_host_active`) that
/// currently host `>= 1` active HTTPS (`Web` or `Folder`) share
/// ([`super::host_has_active_https_shares`]) and returns one entry per `(host_pubkey, scope)`
/// whose latest non-revoked grant expires within `<= threshold_secs`.
///
/// Grouping by `(host_pubkey, scope)` prevents false warnings during normal overlapping renewal
/// windows, and filtering to active HTTPS hosts prevents false expiry alerts on idle default-on
/// desktop member hosts (`v0.2.15` §3.3 / `RT-6`).
pub fn collect_expiring_cert_grants_within(
    state: &AuthorityState,
    rec: &PenClientRecord,
    state_dir: Option<&Path>,
    now_unix: i64,
    threshold_secs: i64,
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
        if !super::share_resolve::host_has_active_https_shares(rec, state_dir, &key) {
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
        if remaining_secs <= threshold_secs {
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

/// Inspects `state.effective_active_grants()` for active hosts (`state.is_host_active`) that
/// currently host `>= 1` active HTTPS (`Web` or `Folder`) share
/// ([`super::host_has_active_https_shares`]) and returns one warning per `(host_pubkey, scope)`
/// whose latest non-revoked grant expires within `<= 14 days`.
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
    collect_expiring_cert_grants_within(
        state,
        rec,
        state_dir,
        now_unix,
        EXPIRING_GRANT_WARN_THRESHOLD_SECS,
    )
}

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
/// Resolves `server_query` (`<handle|machine|64-hex>`) strictly against Layer-0 active hosts.
#[allow(clippy::too_many_arguments)]
pub async fn issue_cert_grant(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    pen_target: &PenTarget,
    server_query: &str,
    ttl_days: u64,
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
            "pen '{}' is frozen due to a security conflict; run `hogman pen recover --pen {}` with your 24-word recovery phrase",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    if sk_owner.public_key() != state.pk_owner() {
        bail!(
            "issuing a host certificate grant is an owner-only action for pen '{}'; run this command on your owner device (or recover ownership with `hogman pen recover --pen {}`)",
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
    })
}

/// Revokes a Layer-0 ACME `CertGrant` (`RevokeGrantOp`).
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
            "pen '{}' is frozen due to a security conflict; run `hogman pen recover --pen {}` with your 24-word recovery phrase",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    if sk_owner.public_key() != state.pk_owner() {
        bail!(
            "revoking a host certificate grant is an owner-only action for pen '{}'; run this command on your owner device (or recover ownership with `hogman pen recover --pen {}`)",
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
}

/// Result of interactive owner `CertGrant` renewal (`hogman grant renew`).
#[derive(Debug, Clone, Serialize)]
pub struct RenewCertGrantsOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub renewed: Vec<RenewedCertGrantItem>,
    pub skipped_not_due: usize,
    pub registry_synced: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_remaining_secs: Option<i64>,
}

/// Interactively inspects live [`AuthorityState::effective_active_grants`] for `pen_or_slug`
/// and renews every active HTTPS host whose best covering grant expires within `<= 30 days`
/// using `ttl_days` (`1..=90`, default `90`).
///
/// Strictly skips idle hosts with zero active HTTPS (`Web` or `Folder`) shares
/// (`v0.2.15` §3.3 / `RT-6`).
#[allow(clippy::too_many_arguments)]
pub async fn renew_due_cert_grants(
    store: &mut ClientStore,
    owner: &dyn OwnerKeyVaultStore,
    pen_or_slug: &str,
    ttl_days: u64,
    offline: bool,
    allow_insecure_http: bool,
    now_unix: i64,
) -> anyhow::Result<RenewCertGrantsOutcome> {
    if !(1..=90).contains(&ttl_days) {
        bail!("--ttl-days must be between 1 and 90 (got {ttl_days})");
    }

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
            "pen '{}' is frozen due to a security conflict; run `hogman pen recover --pen {}` with your 24-word recovery phrase",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    if state.is_pending_delete() {
        bail!("pen '{}' is pending deletion", rec.pen_slug);
    }
    if sk_owner.public_key() != state.pk_owner() {
        bail!(
            "renewing host certificate grants is an owner-only action for pen '{}'; run this command on your owner device (or recover ownership with `hogman pen recover --pen {}`)",
            rec.pen_slug,
            rec.pen_slug
        );
    }

    let rec_snapshot = store
        .get_pen(&rec.group_id)
        .cloned()
        .unwrap_or_else(|| rec.clone());
    let mut best_by_host: BTreeMap<Ed25519PublicKey, (GrantId, i64)> = BTreeMap::new();
    for (_, grant) in state.effective_active_grants() {
        if !super::share_resolve::host_has_active_https_shares(
            &rec_snapshot,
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

    let mut renewed = Vec::new();
    let mut skipped_not_due = 0usize;
    let mut any_registry_synced = false;
    let ttl_secs = (ttl_days as i64).saturating_mul(86_400);

    for (host_pubkey, (best_gid, best_exp)) in best_by_host {
        if best_exp.saturating_sub(now_unix) > RENEW_GRANT_THRESHOLD_SECS {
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

        renewed.push(RenewedCertGrantItem {
            old_grant_id: Some(best_gid),
            new_grant_id,
            host_pubkey,
            ttl_days,
            expires_at_unix: new_expires_at,
            entry_seq: entry.body.seq,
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

    let registry_synced = any_registry_synced || (client_opt.is_some() && renewed.is_empty());
    Ok(RenewCertGrantsOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        renewed,
        skipped_not_due,
        registry_synced,
        earliest_remaining_secs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hogman_dag::test_support::{DagFixture, TempStateDir};
    use hogman_dag::{HostShareEntry, HostShareKind};
    use url::Url;

    #[test]
    fn collect_expiring_cert_grants_within_respects_custom_threshold() {
        let tmp = TempStateDir::new("cert-grants-within");
        let now_unix: i64 = 1_770_000_000;
        let mut dag = DagFixture::new_pen_with_options("farm", true, false);
        let host_pk = dag.initial_device_pk;

        // Issue a grant expiring in 20 days (> 14d warn window, <= 30d renewal window).
        let grant_id = GrantId::generate().unwrap();
        let expires_at_unix = now_unix + 20 * 86_400;
        let ns1_grant_sig = sign_acme_root_grant(
            &dag.owner_sk,
            &dag.group_id,
            dag.state.owner_epoch(),
            &grant_id,
            &host_pk,
            expires_at_unix,
        );
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: dag.group_id,
            seq: dag.state.head_seq() + 1,
            prev_hash: dag.state.head_hash(),
            owner_epoch: dag.state.owner_epoch(),
            recovery_epoch: dag.state.recovery_epoch(),
            author: dag.owner_pk,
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
        .sign(&dag.owner_sk)
        .unwrap();
        dag.state.apply_entry(entry, None).unwrap();

        let mut rec = PenClientRecord::new_active(
            dag.group_id,
            dag.genesis_hash(),
            "farm".to_owned(),
            "p.hogpen.example".to_owned(),
            host_pk,
            dag.owner_pk,
            dag.rec_bundle.pk_recovery,
            1,
            1,
            1,
            dag.state.head_seq(),
            dag.state.head_hash(),
            Url::parse("http://127.0.0.1:9").unwrap(),
            vec![],
            Some(dag.directory.clone()),
        );
        rec.cached_host_shares.insert(
            host_pk,
            vec![HostShareEntry {
                slug: "docs".to_owned(),
                kind: HostShareKind::Web,
                display_name: Some("Docs".to_owned()),
                stream_proto: None,
                default_port: None,
                stream_http_identity: false,
                stream_allow_relay: false,
            }],
        );

        // 14d default helper returns empty for a grant with 20d remaining.
        assert!(
            collect_expiring_cert_grants(&dag.state, &rec, Some(tmp.path()), now_unix).is_empty()
        );
        // 30d renewal helper returns the grant!
        let due = collect_expiring_cert_grants_within(
            &dag.state,
            &rec,
            Some(tmp.path()),
            now_unix,
            RENEW_GRANT_THRESHOLD_SECS,
        );
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].grant_id, grant_id);
        assert_eq!(due[0].remaining_secs, 20 * 86_400);

        // 19d threshold returns empty (strictly > threshold).
        assert!(
            collect_expiring_cert_grants_within(
                &dag.state,
                &rec,
                Some(tmp.path()),
                now_unix,
                19 * 86_400,
            )
            .is_empty()
        );
    }
}
