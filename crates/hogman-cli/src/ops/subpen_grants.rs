//! Reusable Layer-0 Sub-Pen delegation and ACME `CertGrant` operations shared between
//! `hogman` CLI commands and `AdminUiServer`.

use anyhow::bail;
use serde::Serialize;

use hogman_dag::names::validate_subpen_slug;
use hogman_dag::{
    CertGrantScope, DirectorySnapshot, DnsScopeCommit, Ed25519PublicKey, GrantId,
    GrantSubPenAdminOp, GroupId, IssueCertGrantOp, LogOp, PROTOCOL_VERSION, RevokeGrantOp,
    ScopeSalt, SigAlg, SubPenId, SubPenProfile, UnsignedLogEntry, compute_dns_scope_commit,
    sign_acme_root_grant, sign_acme_subpen_delegation, sign_acme_subpen_grant,
    validate_directory_display_str,
};

use crate::state::{AutoRenewGrantRecord, AutoRenewScope, ClientStore, KeychainStore};

use super::directory::{load_or_hydrate_directory, publish_directory_with_state};
use super::resolve::{PenTarget, ResolveDeviceOpts, resolve_single_device};
use super::subpen::{load_owner_or_device_signer, verify_subpen_authority};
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
    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, client_opt.as_ref(), &sk_owner).await?;

    let admin_pk = match admin_device_hex {
        Some(ref selector) => {
            resolve_single_device(
                &state,
                &hydrated.snapshot,
                selector,
                ResolveDeviceOpts {
                    require_host: false,
                    exclude_device: None,
                },
            )?
            .device_pubkey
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

    let hydrated_dir = hydrated.snapshot;
    let hydrated_dir_seq = hydrated.dir_seq;
    store.mutate_pen_atomic(&rec.group_id, |updated_rec| {
        updated_rec.head_seq = state.head_seq();
        updated_rec.head_hash = state.head_hash();
        if (updated_rec.owner_epoch, updated_rec.gmk_epoch)
            == (state.owner_epoch(), state.gmk_epoch())
            && hydrated_dir_seq >= updated_rec.directory_seq
        {
            updated_rec.directory = Some(hydrated_dir);
            updated_rec.directory_seq = hydrated_dir_seq;
        }
        Ok(())
    })?;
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

/// Resolved server + certificate scope preview printed before signing `issue-grant` (`#4424`).
#[derive(Debug, Clone)]
pub struct IssueGrantTargetPreview {
    pub pen_slug: String,
    pub pen_apex: String,
    pub subpen_slug: Option<String>,
    pub host_pubkey: Ed25519PublicKey,
    pub handle: Option<String>,
    pub device_name: Option<String>,
    pub fingerprint: String,
    pub cert_scope_pattern: String,
}

/// Resolves the target server (`<handle|machine|64hex>`) and exact certificate scope pattern
/// before signing `hogman issue-grant` (`#4424`, `#4434`).
pub async fn prepare_issue_grant_target(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_target: &PenTarget,
    server_query: &str,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<IssueGrantTargetPreview> {
    let rec = resolve_pen(store, &pen_target.pen_slug)?.clone();
    let (signer_sk, _) = load_owner_or_device_signer(keychain, rec.group_id, rec.device_pubkey)?;
    let (state, client_opt) =
        sync_owner_log_or_local(store, &rec, &signer_sk, allow_insecure_http, offline).await?;
    let hydrated_opt =
        load_or_hydrate_directory(store, keychain, &state, client_opt.as_ref(), &signer_sk)
            .await
            .ok();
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
    let cert_scope_pattern = match &pen_target.subpen_slug {
        Some(sp) => format!("*--{sp}--{}.{}", rec.pen_slug, rec.pen_apex),
        None => format!("*.{}", rec.pen_apex),
    };
    Ok(IssueGrantTargetPreview {
        pen_slug: rec.pen_slug,
        pen_apex: rec.pen_apex,
        subpen_slug: pen_target.subpen_slug.clone(),
        host_pubkey: cand.device_pubkey,
        handle: cand.handle,
        device_name: cand.device_name,
        fingerprint: cand.fingerprint,
        cert_scope_pattern,
    })
}

/// Issues a Layer-0 ACME `CertGrant` (`RootPen` or `SubPen`) with zero-CBOR `ns1` attestation.
///
/// Accepts `<pen>` or `<pen>/<subpen>` via [`PenTarget`], resolves `server_query` (`<handle|machine|64-hex>`)
/// strictly against Layer-0 active hosts, auto-loads verified `scope_salt` from `DirectorySnapshot`
/// (allowing explicit `scope_salt_hex` override for `--offline`), and records a local-only `0600`
/// [`AutoRenewGrantRecord`] ONLY when opt-in `auto_renew == true` (preserving exact `ttl_days`
/// `1..=90` so renewals never widen short explicit grants; `#4416`, `#4424`, `#4433`, `B-M1`).
#[allow(clippy::too_many_arguments)]
pub async fn issue_cert_grant(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_target: &PenTarget,
    server_query: &str,
    scope_salt_hex: Option<String>,
    ttl_days: u64,
    auto_renew: bool,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<IssueCertGrantOutcome> {
    if !(1..=90).contains(&ttl_days) {
        bail!("--ttl-days must be between 1 and 90 (got {ttl_days})");
    }

    let rec = resolve_pen(store, &pen_target.pen_slug)?.clone();
    let (signer_sk, _is_owner_key) =
        load_owner_or_device_signer(keychain, rec.group_id, rec.device_pubkey)?;

    let (mut state, client_opt) =
        sync_owner_log_or_local(store, &rec, &signer_sk, allow_insecure_http, offline).await?;
    if state.is_frozen() {
        bail!("pen '{}' is frozen pending RotateOwner", rec.pen_slug);
    }

    let hydrated_opt =
        load_or_hydrate_directory(store, keychain, &state, client_opt.as_ref(), &signer_sk)
            .await
            .ok();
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

    let (scope, scope_str, subpen_id_out, commit_out, auto_renew_scope, ns1_grant_sig) =
        match &pen_target.subpen_slug {
            None => {
                if scope_salt_hex.is_some() {
                    bail!("--scope-salt can only be passed together with a Sub-Pen target");
                }
                if signer_sk.public_key() != state.pk_owner() {
                    bail!(
                        "Root-Pen IssueCertGrant requires pen owner signing key sk_owner (SubPenAdmin is confined to its Sub-Pen)"
                    );
                }
                let sig = sign_acme_root_grant(
                    &signer_sk,
                    &rec.group_id,
                    state.owner_epoch(),
                    &grant_id,
                    &host_pk,
                    expires_at_unix,
                );
                (
                    CertGrantScope::RootPen,
                    "root",
                    None,
                    None,
                    AutoRenewScope::RootPen,
                    sig,
                )
            }
            Some(sp_slug) => {
                validate_subpen_slug(sp_slug)?;
                let salt = match scope_salt_hex {
                    Some(ref s) => ScopeSalt::from_hex(s)?,
                    None => dir_ref
                        .subpens
                        .values()
                        .find(|sp| sp.slug == *sp_slug)
                        .map(|sp| sp.scope_salt)
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "--scope-salt is required for Sub-Pen '{sp_slug}' (not cached locally)"
                            )
                        })?,
                };
                let dns_scope_commit = compute_dns_scope_commit(&rec.group_id, sp_slug, &salt)?;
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
                verify_subpen_authority(&state, &signer_sk.public_key(), &subpen_id, sp_slug)?;
                let sig = sign_acme_subpen_grant(
                    &signer_sk,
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
                    AutoRenewScope::SubPen {
                        subpen_id,
                        subpen_slug: sp_slug.clone(),
                        scope_salt: salt,
                    },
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
        author: signer_sk.public_key(),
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
    .sign(&signer_sk)?;

    state.apply_entry(entry.clone(), None)?;
    store.persist_pending_op(&entry)?;
    let mut registry_synced = false;
    if let Some(client) = client_opt {
        client
            .append_entry(&signer_sk, &rec.group_id, &entry, None, &[])
            .await?;
        store.clear_pending_op(&rec.group_id, entry.body.seq)?;
        registry_synced = true;
    }

    let auto_renew_enabled = auto_renew;
    store.mutate_pen_atomic(&rec.group_id, |updated_rec| {
        updated_rec.head_seq = state.head_seq();
        updated_rec.head_hash = state.head_hash();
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
                scope: auto_renew_scope,
                ttl_days,
                last_renewed_at_unix: now_unix,
                expires_at_unix,
            });
        }
        Ok(())
    })?;
    store.save_pen_authority_log(&state)?;

    Ok(IssueCertGrantOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        grant_id,
        host_pubkey: host_pk,
        signer_pubkey: signer_sk.public_key(),
        scope: scope_str.to_owned(),
        subpen_id: subpen_id_out,
        dns_scope_commit: commit_out,
        owner_epoch: state.owner_epoch(),
        expires_at_unix,
        entry_seq: entry.body.seq,
        registry_synced,
        auto_renew_enabled,
    })
}

/// Revokes a Layer-0 ACME `CertGrant` (`RevokeGrantOp`) and removes any matching entry from
/// the local `0600` `auto_renew_grants` list (`#4416`).
pub async fn revoke_cert_grant(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_or_slug: &str,
    grant_id_hex: &str,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<RevokeCertGrantOutcome> {
    let grant_id = GrantId::from_hex(grant_id_hex)?;
    let rec = resolve_pen(store, pen_or_slug)?.clone();
    let (signer_sk, _) = load_owner_or_device_signer(keychain, rec.group_id, rec.device_pubkey)?;

    let (mut state, client_opt) =
        sync_owner_log_or_local(store, &rec, &signer_sk, allow_insecure_http, offline).await?;
    if state.is_frozen() {
        bail!("pen '{}' is frozen pending RotateOwner", rec.pen_slug);
    }

    let existing = state
        .active_grants()
        .get(&grant_id)
        .cloned()
        .ok_or_else(|| {
            anyhow::anyhow!(
                "grant_id {} is not an active CertGrant in pen '{}'",
                grant_id.to_hex(),
                rec.pen_slug
            )
        })?;

    match &existing.scope {
        CertGrantScope::RootPen => {
            if signer_sk.public_key() != state.pk_owner() {
                bail!("revoking a Root-Pen CertGrant requires pen owner signing key sk_owner");
            }
        }
        CertGrantScope::SubPen { subpen_id, .. } => {
            verify_subpen_authority(&state, &signer_sk.public_key(), subpen_id, &subpen_id.to_hex())?;
        }
    }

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
        op: LogOp::RevokeGrant(RevokeGrantOp { grant_id }),
    }
    .sign(&signer_sk)?;

    state.apply_entry(entry.clone(), None)?;
    store.persist_pending_op(&entry)?;
    let mut registry_synced = false;
    if let Some(client) = client_opt {
        client
            .append_entry(&signer_sk, &rec.group_id, &entry, None, &[])
            .await?;
        store.clear_pending_op(&rec.group_id, entry.body.seq)?;
        registry_synced = true;
    }

    store.mutate_pen_atomic(&rec.group_id, |updated_rec| {
        updated_rec.head_seq = state.head_seq();
        updated_rec.head_hash = state.head_hash();
        updated_rec.owner_epoch = state.owner_epoch();
        updated_rec.remove_auto_renew_for_grant(&grant_id);
        Ok(())
    })?;
    store.save_pen_authority_log(&state)?;

    Ok(RevokeCertGrantOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        grant_id,
        host_pubkey: existing.host_pubkey,
        signer_pubkey: signer_sk.public_key(),
        entry_seq: entry.body.seq,
        registry_synced,
    })
}
