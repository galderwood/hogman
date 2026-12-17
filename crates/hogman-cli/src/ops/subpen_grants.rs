//! Reusable Layer-0 Sub-Pen delegation and ACME `CertGrant` operations shared between
//! `hogman` CLI commands and `AdminUiServer`.

use anyhow::bail;
use serde::Serialize;

use hogman_dag::names::validate_subpen_slug;
use hogman_dag::{
    CertGrantScope, DnsScopeCommit, Ed25519PublicKey, GrantId, GrantSubPenAdminOp, GroupId,
    IssueCertGrantOp, LogOp, PROTOCOL_VERSION, ScopeSalt, SigAlg, SubPenId, SubPenProfile,
    UnsignedLogEntry, compute_dns_scope_commit, sign_acme_root_grant, sign_acme_subpen_delegation,
    sign_acme_subpen_grant, validate_directory_display_str,
};

use crate::state::{ClientStore, KeychainStore};

use super::directory::{load_or_hydrate_directory, publish_directory_with_state};
use super::sync::sync_owner_log_or_local;
use super::{load_owner_secret_key, resolve_pen, unix_now_secs};

/// Result of creating a new Sub-Pen (`GrantSubPenAdmin` + directory publish).
#[derive(Debug, Clone, Serialize)]
pub struct CreateSubpenOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub subpen_id: SubPenId,
    pub subpen_slug: String,
    pub admin_device_pubkey: Ed25519PublicKey,
    pub scope_salt: ScopeSalt,
    pub dns_scope_commit: DnsScopeCommit,
    pub entry_seq: u64,
    pub directory_seq: u64,
    pub registry_synced: bool,
}

/// Result of delegating `SubPenAdmin` on an existing Sub-Pen.
#[derive(Debug, Clone, Serialize)]
pub struct GrantSubpenAdminOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub subpen_id: SubPenId,
    pub subpen_slug: String,
    pub admin_device_pubkey: Ed25519PublicKey,
    pub dns_scope_commit: DnsScopeCommit,
    pub entry_seq: u64,
    pub registry_synced: bool,
}

/// Result of issuing a Layer-0 ACME `CertGrant` (`RootPen` or `SubPen`).
#[derive(Debug, Clone, Serialize)]
pub struct IssueCertGrantOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub grant_id: GrantId,
    pub host_pubkey: Ed25519PublicKey,
    pub signer_pubkey: Ed25519PublicKey,
    pub scope: String,
    pub subpen_id: Option<SubPenId>,
    pub dns_scope_commit: Option<DnsScopeCommit>,
    pub owner_epoch: u64,
    pub expires_at_unix: i64,
    pub entry_seq: u64,
    pub registry_synced: bool,
}

/// Creates a new Sub-Pen (`GrantSubPenAdmin` with salted `dns_scope_commit`), records its
/// `SubPenProfile` in the GMK-encrypted directory, and publishes `/directory` when online.
#[allow(clippy::too_many_arguments)]
pub async fn create_subpen(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    subpen_slug: &str,
    admin_device_hex: Option<String>,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<CreateSubpenOutcome> {
    validate_subpen_slug(subpen_slug)?;
    validate_directory_display_str("subpen.name", subpen_slug)?;
    let rec = resolve_pen(store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;

    let (mut state, client_opt) =
        sync_owner_log_or_local(store, &rec, &sk_owner, allow_insecure_http, offline).await?;

    let admin_pk = match admin_device_hex {
        Some(ref hex_pk) => {
            let pk = Ed25519PublicKey::from_hex(hex_pk)?;
            pk.validate()?;
            pk
        }
        None => rec.device_pubkey,
    };
    if !state.active_devices().contains_key(&admin_pk) {
        bail!(
            "Sub-Pen admin device {} is not an active device in pen '{}'",
            admin_pk.to_hex(),
            rec.pen_slug
        );
    }

    let subpen_id = SubPenId::generate()?;
    let salt = ScopeSalt::generate()?;
    let dns_scope_commit = compute_dns_scope_commit(&rec.group_id, subpen_slug, &salt)?;
    let ns1_delegation_sig = sign_acme_subpen_delegation(
        &sk_owner,
        &rec.group_id,
        state.owner_epoch(),
        &subpen_id,
        &admin_pk,
        &dns_scope_commit,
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
        op: LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id,
            device_pubkey: admin_pk,
            dns_scope_commit,
            ns1_delegation_sig,
        }),
    }
    .sign(&sk_owner)?;

    state.apply_entry(entry.clone(), None)?;
    store.persist_pending_op(&entry)?;
    let mut registry_synced = false;
    if let Some(ref client) = client_opt {
        client
            .append_entry(&sk_owner, &rec.group_id, &entry, None, &[])
            .await?;
        store.clear_pending_op(&rec.group_id, entry.body.seq)?;
        registry_synced = true;
    }

    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, client_opt.as_ref(), &sk_owner).await?;
    let mut dir = hydrated.snapshot;
    dir.subpens.insert(
        subpen_id,
        SubPenProfile {
            name: subpen_slug.to_owned(),
            slug: subpen_slug.to_owned(),
            scope_salt: salt,
        },
    );

    let pub_out = publish_directory_with_state(
        store,
        keychain,
        &state,
        client_opt.as_ref(),
        &sk_owner,
        dir,
        hydrated.dir_seq,
    )
    .await?;

    Ok(CreateSubpenOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        subpen_id,
        subpen_slug: subpen_slug.to_owned(),
        admin_device_pubkey: admin_pk,
        scope_salt: salt,
        dns_scope_commit,
        entry_seq: entry.body.seq,
        directory_seq: pub_out.dir_seq,
        registry_synced,
    })
}

/// Delegates `SubPenAdmin` on an existing Sub-Pen to an active pen device.
#[allow(clippy::too_many_arguments)]
pub async fn grant_subpen_admin(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    subpen_slug: &str,
    admin_device_hex: &str,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<GrantSubpenAdminOutcome> {
    validate_subpen_slug(subpen_slug)?;
    validate_directory_display_str("subpen.name", subpen_slug)?;
    let admin_pk = Ed25519PublicKey::from_hex(admin_device_hex)?;
    admin_pk.validate()?;

    let rec = resolve_pen(store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let (mut state, client_opt) =
        sync_owner_log_or_local(store, &rec, &sk_owner, allow_insecure_http, offline).await?;

    if !state.active_devices().contains_key(&admin_pk) {
        bail!(
            "Sub-Pen admin device {} is not an active device in pen '{}'",
            admin_pk.to_hex(),
            rec.pen_slug
        );
    }

    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, client_opt.as_ref(), &sk_owner).await?;
    let Some((subpen_id, salt)) = hydrated
        .snapshot
        .subpens
        .iter()
        .find(|(_, profile)| profile.slug == subpen_slug)
        .map(|(id, profile)| (*id, profile.scope_salt))
    else {
        bail!(
            "Sub-Pen '{subpen_slug}' not found in pen '{}' directory",
            rec.pen_slug
        );
    };
    let dns_scope_commit = compute_dns_scope_commit(&rec.group_id, subpen_slug, &salt)?;
    if !state
        .subpen_commits()
        .get(&subpen_id)
        .is_some_and(|c| c.ct_eq(&dns_scope_commit))
    {
        bail!("Sub-Pen '{subpen_slug}' commit does not match active Layer-0 state");
    }

    let ns1_delegation_sig = sign_acme_subpen_delegation(
        &sk_owner,
        &rec.group_id,
        state.owner_epoch(),
        &subpen_id,
        &admin_pk,
        &dns_scope_commit,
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
        op: LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id,
            device_pubkey: admin_pk,
            dns_scope_commit,
            ns1_delegation_sig,
        }),
    }
    .sign(&sk_owner)?;

    state.apply_entry(entry.clone(), None)?;
    store.persist_pending_op(&entry)?;
    let mut registry_synced = false;
    if let Some(client) = client_opt {
        client
            .append_entry(&sk_owner, &rec.group_id, &entry, None, &[])
            .await?;
        store.clear_pending_op(&rec.group_id, entry.body.seq)?;
        registry_synced = true;
    }

    let mut updated_rec = store
        .get_pen(&rec.group_id)
        .cloned()
        .unwrap_or_else(|| rec.clone());
    updated_rec.head_seq = state.head_seq();
    updated_rec.head_hash = state.head_hash();
    if (updated_rec.owner_epoch, updated_rec.gmk_epoch) == (state.owner_epoch(), state.gmk_epoch())
        && hydrated.dir_seq >= updated_rec.directory_seq
    {
        updated_rec.directory = Some(hydrated.snapshot);
        updated_rec.directory_seq = hydrated.dir_seq;
    }
    store.upsert_pen(updated_rec)?;
    store.save_pen_authority_log(&state)?;

    Ok(GrantSubpenAdminOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        subpen_id,
        subpen_slug: subpen_slug.to_owned(),
        admin_device_pubkey: admin_pk,
        dns_scope_commit,
        entry_seq: entry.body.seq,
        registry_synced,
    })
}

/// Issues a Layer-0 ACME `CertGrant` (`RootPen` or `SubPen`) with zero-CBOR `ns1` attestation.
#[allow(clippy::too_many_arguments)]
pub async fn issue_cert_grant(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    host_pubkey_hex: &str,
    subpen_slug: Option<String>,
    scope_salt_hex: Option<String>,
    ttl_days: u64,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<IssueCertGrantOutcome> {
    if !(1..=90).contains(&ttl_days) {
        bail!("--ttl-days must be between 1 and 90 (got {ttl_days})");
    }
    let host_pk = Ed25519PublicKey::from_hex(host_pubkey_hex)?;
    host_pk.validate()?;

    let rec = resolve_pen(store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;

    let (mut state, client_opt) =
        sync_owner_log_or_local(store, &rec, &sk_owner, allow_insecure_http, offline).await?;

    let grant_id = GrantId::generate()?;
    let now_unix = unix_now_secs();
    let expires_at_unix = now_unix
        .checked_add((ttl_days as i64).saturating_mul(86_400))
        .ok_or_else(|| anyhow::anyhow!("grant expiry timestamp overflow"))?;

    let (scope, scope_str, subpen_id_out, commit_out, ns1_grant_sig) = match subpen_slug {
        None => {
            if scope_salt_hex.is_some() {
                bail!("--scope-salt can only be passed together with --subpen");
            }
            let sig = sign_acme_root_grant(
                &sk_owner,
                &rec.group_id,
                state.owner_epoch(),
                &grant_id,
                &host_pk,
                expires_at_unix,
            );
            (CertGrantScope::RootPen, "root", None, None, sig)
        }
        Some(sp_slug) => {
            validate_subpen_slug(&sp_slug)?;
            let salt = match scope_salt_hex {
                Some(ref s) => ScopeSalt::from_hex(s)?,
                None => rec
                    .directory
                    .as_ref()
                    .and_then(|d| {
                        d.subpens
                            .values()
                            .find(|sp| sp.slug == sp_slug)
                            .map(|sp| sp.scope_salt)
                    })
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "--scope-salt is required for Sub-Pen '{sp_slug}' (not cached locally)"
                        )
                    })?,
            };
            let dns_scope_commit = compute_dns_scope_commit(&rec.group_id, &sp_slug, &salt)?;
            let subpen_id = state
                .subpen_commits()
                .iter()
                .find_map(|(id, commit)| {
                    if commit.ct_eq(&dns_scope_commit) {
                        Some(*id)
                    } else {
                        None
                    }
                })
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "no active Sub-Pen matching (subpen='{sp_slug}', scope_salt) found in Layer-0 state"
                    )
                })?;
            let sig = sign_acme_subpen_grant(
                &sk_owner,
                &rec.group_id,
                state.owner_epoch(),
                &grant_id,
                &host_pk,
                &dns_scope_commit,
                expires_at_unix,
            );
            (
                CertGrantScope::SubPen {
                    subpen_id,
                    dns_scope_commit,
                },
                "subpen",
                Some(subpen_id),
                Some(dns_scope_commit),
                sig,
            )
        }
    };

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
            scope,
            expires_at_unix,
            ns1_grant_sig,
        }),
    }
    .sign(&sk_owner)?;

    state.apply_entry(entry.clone(), None)?;
    store.persist_pending_op(&entry)?;
    let mut registry_synced = false;
    if let Some(client) = client_opt {
        client
            .append_entry(&sk_owner, &rec.group_id, &entry, None, &[])
            .await?;
        store.clear_pending_op(&rec.group_id, entry.body.seq)?;
        registry_synced = true;
    }

    let mut updated_rec = store
        .get_pen(&rec.group_id)
        .cloned()
        .unwrap_or_else(|| rec.clone());
    updated_rec.head_seq = state.head_seq();
    updated_rec.head_hash = state.head_hash();
    updated_rec.owner_epoch = state.owner_epoch();
    store.upsert_pen(updated_rec)?;
    store.save_pen_authority_log(&state)?;

    Ok(IssueCertGrantOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        grant_id,
        host_pubkey: host_pk,
        signer_pubkey: sk_owner.public_key(),
        scope: scope_str.to_owned(),
        subpen_id: subpen_id_out,
        dns_scope_commit: commit_out,
        owner_epoch: state.owner_epoch(),
        expires_at_unix,
        entry_seq: entry.body.seq,
        registry_synced,
    })
}
