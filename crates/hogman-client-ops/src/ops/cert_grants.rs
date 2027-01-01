//! Reusable Layer-0 ACME `CertGrant` operations shared between `hogman` CLI commands
//! and `hogman vt100`.

use anyhow::bail;
use serde::Serialize;

use hogman_dag::{
    CERT_GRANT_NO_EXPIRY_UNIX, DirectorySnapshot, Ed25519PublicKey, GrantId, GroupId,
    IssueCertGrantOp, LogOp, PROTOCOL_VERSION, RevokeGrantOp, SigAlg, UnsignedLogEntry,
    sign_acme_root_grant,
};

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

    let grant_id = GrantId::generate()?;
    let expires_at_unix = CERT_GRANT_NO_EXPIRY_UNIX;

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
