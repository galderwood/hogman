//! Reusable Layer-0 ACME `CertGrant` operations shared between `hogman` CLI commands
//! and `hogman vt100`.

use std::collections::BTreeMap;

use anyhow::bail;
use serde::Serialize;

use hogman_dag::{
    AuthorityState, CERT_GRANT_NO_EXPIRY_UNIX, DirectorySnapshot, Ed25519PublicKey,
    Ed25519SecretKey, GrantId, GroupId, IssueCertGrantOp, LogOp, PROTOCOL_VERSION, RevokeGrantOp,
    SigAlg, SignedLogEntry, UnsignedLogEntry, sign_acme_root_grant,
};

use crate::registry_client::RegistryClient;
use crate::state::{ClientStore, HotKeychainStore, OwnerKeyVaultStore};

use super::directory::load_or_hydrate_directory;
use super::resolve::{PenTarget, ResolveDeviceOpts, resolve_single_device};
use super::sync::sync_owner_log_or_local;
use super::{load_owner_secret_key, resolve_pen};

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

/// Result of a best-effort one-shot migration of legacy finite `CertGrant`s to
/// [`CERT_GRANT_NO_EXPIRY_UNIX`] (`D-137`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegacyCertGrantMigrationOutcome {
    pub issued_grants: Vec<(Ed25519PublicKey, GrantId, u64)>,
    pub failed_hosts: usize,
}

/// Builds and signs a Layer-0 `IssueCertGrant` entry stamped with [`CERT_GRANT_NO_EXPIRY_UNIX`]
/// (D-135 Design A: host cert authority lasts until explicitly revoked).
pub(crate) fn build_sentinel_cert_grant_entry(
    sk_owner: &Ed25519SecretKey,
    state: &AuthorityState,
    host_pubkey: Ed25519PublicKey,
) -> anyhow::Result<(GrantId, SignedLogEntry)> {
    let group_id = state.group_id();
    let grant_id = GrantId::generate()?;
    let expires_at_unix = CERT_GRANT_NO_EXPIRY_UNIX;
    let ns1_grant_sig = sign_acme_root_grant(
        sk_owner,
        &group_id,
        state.owner_epoch(),
        &grant_id,
        &host_pubkey,
        expires_at_unix,
    );
    let entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id,
            host_pubkey,
            expires_at_unix,
            ns1_grant_sig,
        }),
    }
    .sign(sk_owner)?;
    Ok((grant_id, entry))
}

/// Returns every active host (`is_host == true`, not revoked) in the current `owner_epoch`
/// that holds at least one active finite `CertGrant` (`expires_at_unix < CERT_GRANT_NO_EXPIRY_UNIX`)
/// and zero active sentinel grants (`expires_at_unix >= CERT_GRANT_NO_EXPIRY_UNIX`) (`D-137`).
pub fn hosts_needing_legacy_cert_grant_migration(state: &AuthorityState) -> Vec<Ed25519PublicKey> {
    if state.is_frozen() || state.is_pending_delete() {
        return Vec::new();
    }
    let mut host_flags: BTreeMap<Ed25519PublicKey, (bool, bool)> = BTreeMap::new();
    for (_, grant) in state.effective_active_grants() {
        let entry = host_flags.entry(grant.host_pubkey).or_insert((false, false));
        if grant.expires_at_unix >= CERT_GRANT_NO_EXPIRY_UNIX {
            entry.1 = true;
        } else {
            entry.0 = true;
        }
    }
    host_flags
        .into_iter()
        .filter_map(|(host_pk, (has_finite, has_sentinel))| {
            (has_finite && !has_sentinel).then_some(host_pk)
        })
        .collect()
}

/// Best-effort one-shot migration (`D-137`): for every active host in the current `owner_epoch`
/// that holds an active finite `CertGrant` (`expires_at_unix < CERT_GRANT_NO_EXPIRY_UNIX`) and
/// zero active sentinel grants, issues a new [`CERT_GRANT_NO_EXPIRY_UNIX`] grant using the
/// already-unlocked `sk_owner` without revoking the legacy finite grant.
///
/// Never fails the caller's primary command: registry rejection (for example an unupgraded
/// registry enforcing a 90-day TTL cap) or transport errors are logged with `tracing::warn!` and
/// skipped so the next owner write retries automatically. Emits 0 entries once every active host
/// holds a sentinel grant.
pub fn migrate_legacy_finite_cert_grants_best_effort<'a>(
    store: &'a mut ClientStore,
    state: &'a mut AuthorityState,
    client: &'a RegistryClient,
    sk_owner: &'a Ed25519SecretKey,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = LegacyCertGrantMigrationOutcome> + Send + 'a>,
> {
    if state.is_frozen()
        || state.is_pending_delete()
        || sk_owner.public_key() != state.pk_owner()
    {
        return Box::pin(std::future::ready(LegacyCertGrantMigrationOutcome::default()));
    }

    let targets = hosts_needing_legacy_cert_grant_migration(state);
    if targets.is_empty() {
        return Box::pin(std::future::ready(LegacyCertGrantMigrationOutcome::default()));
    }

    Box::pin(migrate_legacy_finite_cert_grants_best_effort_inner(
        store, state, client, sk_owner, targets,
    ))
}

/// Same as [`migrate_legacy_finite_cert_grants_best_effort`], for callers holding only an
/// immutable `&AuthorityState` (clones `state` lazily inside the boxed future only when
/// legacy finite grants actually exist, keeping the caller's async frame minimal).
pub(crate) fn migrate_legacy_finite_cert_grants_best_effort_ref<'a>(
    store: &'a mut ClientStore,
    state: &'a AuthorityState,
    client: &'a RegistryClient,
    sk_owner: &'a Ed25519SecretKey,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = LegacyCertGrantMigrationOutcome> + Send + 'a>,
> {
    if state.is_frozen()
        || state.is_pending_delete()
        || sk_owner.public_key() != state.pk_owner()
    {
        return Box::pin(std::future::ready(LegacyCertGrantMigrationOutcome::default()));
    }

    let targets = hosts_needing_legacy_cert_grant_migration(state);
    if targets.is_empty() {
        return Box::pin(std::future::ready(LegacyCertGrantMigrationOutcome::default()));
    }

    Box::pin(async move {
        let mut owned_state = state.clone();
        migrate_legacy_finite_cert_grants_best_effort_inner(
            store,
            &mut owned_state,
            client,
            sk_owner,
            targets,
        )
        .await
    })
}

async fn migrate_legacy_finite_cert_grants_best_effort_inner(
    store: &mut ClientStore,
    state: &mut AuthorityState,
    client: &RegistryClient,
    sk_owner: &Ed25519SecretKey,
    targets: Vec<Ed25519PublicKey>,
) -> LegacyCertGrantMigrationOutcome {
    let mut outcome = LegacyCertGrantMigrationOutcome::default();

    let group_id = state.group_id();
    let pen_slug = store
        .get_pen(&group_id)
        .map(|r| r.pen_slug.clone())
        .unwrap_or_else(|| group_id.to_hex());

    for (idx, host_pk) in targets.iter().copied().enumerate() {
        let (grant_id, entry) = match build_sentinel_cert_grant_entry(sk_owner, state, host_pk) {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!(
                    pen = %pen_slug,
                    host = %host_pk.to_hex(),
                    %err,
                    "failed constructing sentinel CertGrant during legacy grant migration; will retry on next owner write"
                );
                outcome.failed_hosts += 1;
                continue;
            }
        };

        let mut next_state = state.clone();
        if let Err(err) = next_state.apply_entry(entry.clone(), None) {
            tracing::warn!(
                pen = %pen_slug,
                host = %host_pk.to_hex(),
                %err,
                "failed locally applying sentinel CertGrant during legacy grant migration; will retry on next owner write"
            );
            outcome.failed_hosts += 1;
            continue;
        }

        if let Err(err) = client
            .append_entry(sk_owner, &group_id, &entry, None, &[])
            .await
        {
            tracing::warn!(
                pen = %pen_slug,
                host = %host_pk.to_hex(),
                seq = entry.body.seq,
                %err,
                "registry rejected or failed sentinel CertGrant migration (non-fatal; will retry on next owner write)"
            );
            outcome.failed_hosts += targets.len() - idx;
            break;
        }

        let entry_seq = entry.body.seq;
        *state = next_state;
        if let Err(err) = store.mutate_pen_with_locked_post_commit(
            &group_id,
            Some(state),
            |updated_rec| {
                updated_rec.record_verified_authority_head(state);
                updated_rec.owner_epoch = state.owner_epoch();
                Ok(())
            },
            |_, _| Ok(()),
        ) {
            tracing::warn!(
                pen = %pen_slug,
                host = %host_pk.to_hex(),
                seq = entry_seq,
                %err,
                "sentinel CertGrant was accepted by registry but local store persist failed (non-fatal; next sync will reconcile)"
            );
        }
        outcome.issued_grants.push((host_pk, grant_id, entry_seq));
    }

    outcome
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

/// Issues a Layer-0 ACME `CertGrant` with zero-CBOR `ns1` attestation stamped with
/// [`CERT_GRANT_NO_EXPIRY_UNIX`] (D-135 Design A: host cert authority lasts until revoked).
///
/// Resolves `server_query` (`<handle|machine|64-hex>`) strictly against Layer-0 active hosts.
#[allow(clippy::too_many_arguments)]
pub async fn issue_cert_grant(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    pen_target: &PenTarget,
    server_query: &str,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<IssueCertGrantOutcome> {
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

    let expires_at_unix = CERT_GRANT_NO_EXPIRY_UNIX;
    let (grant_id, entry) = build_sentinel_cert_grant_entry(&sk_owner, &state, host_pk)?;

    state.apply_entry(entry.clone(), None)?;
    store.persist_pending_op_if_pen_active(&entry)?;
    let mut registry_synced = false;
    if let Some(ref client) = client_opt {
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

    if let Some(ref client) = client_opt {
        let _ = migrate_legacy_finite_cert_grants_best_effort(
            store, &mut state, client, &sk_owner,
        )
        .await;
    }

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
