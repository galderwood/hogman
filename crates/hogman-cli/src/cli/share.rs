//! Share URL, static PAC, Sub-Pen delegation, and ACME `CertGrant` command handlers:
//! `share`, `subpen`, and `issue-grant`.

use anyhow::bail;

use hogman_dag::names::{ShareLabel, validate_subpen_slug};
use hogman_dag::{
    CertGrantScope, DirectorySnapshot, Ed25519PublicKey, GrantId, GrantSubPenAdminOp,
    IssueCertGrantOp, LogOp, PROTOCOL_VERSION, ScopeSalt, SigAlg, SubPenId, SubPenProfile,
    UnsignedLogEntry, compute_dns_scope_commit, sign_acme_root_grant, sign_acme_subpen_delegation,
    sign_acme_subpen_grant,
};

use crate::pac::{PacPenEntry, generate_static_pac};
use crate::state::{ClientStore, LocalFileKeychain};

use super::sync::sync_owner_log_or_local;
use super::{CliContext, ShareCommand, SubpenCommand, load_owner_secret_key, unix_now_secs};

pub(super) async fn run_issue_grant(
    ctx: &CliContext,
    pen: String,
    host_pubkey: String,
    subpen: Option<String>,
    scope_salt: Option<String>,
    ttl_days: u64,
    offline: bool,
) -> anyhow::Result<()> {
    if !(1..=90).contains(&ttl_days) {
        bail!("--ttl-days must be between 1 and 90 (got {ttl_days})");
    }
    let host_pk = Ed25519PublicKey::from_hex(&host_pubkey)?;
    host_pk.validate()?;

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let Some(rec) = store.find_by_slug(&pen).cloned() else {
        bail!("pen '{pen}' not found in local state");
    };
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
    let sk_owner = load_owner_secret_key(&keychain, rec.group_id)?;

    let (mut state, client_opt) = sync_owner_log_or_local(
        &mut store,
        &rec,
        &sk_owner,
        ctx.allow_insecure_http,
        offline,
    )
    .await?;

    let grant_id = GrantId::generate()?;
    let now_unix = unix_now_secs();
    let expires_at_unix = now_unix
        .checked_add((ttl_days as i64).saturating_mul(86_400))
        .ok_or_else(|| anyhow::anyhow!("grant expiry timestamp overflow"))?;

    let (scope, scope_str, subpen_id_out, commit_out, ns1_grant_sig) = match subpen {
        None => {
            if scope_salt.is_some() {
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
        Some(subpen_slug) => {
            validate_subpen_slug(&subpen_slug)?;
            let salt = match scope_salt {
                Some(ref s) => ScopeSalt::from_hex(s)?,
                None => rec
                    .directory
                    .as_ref()
                    .and_then(|d| {
                        d.subpens
                            .values()
                            .find(|sp| sp.slug == subpen_slug)
                            .map(|sp| sp.scope_salt)
                    })
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "--scope-salt is required for Sub-Pen '{subpen_slug}' (not cached locally)"
                        )
                    })?,
            };
            let dns_scope_commit = compute_dns_scope_commit(&rec.group_id, &subpen_slug, &salt)?;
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
                        "no active Sub-Pen matching (subpen='{subpen_slug}', scope_salt) found in Layer-0 state"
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
                Some(subpen_id.to_hex()),
                Some(dns_scope_commit.to_hex()),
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

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": rec.group_id.to_hex(),
                "grant_id": grant_id.to_hex(),
                "host_pubkey": host_pk.to_hex(),
                "signer_pubkey": sk_owner.public_key().to_hex(),
                "scope": scope_str,
                "subpen_id": subpen_id_out,
                "dns_scope_commit": commit_out,
                "owner_epoch": state.owner_epoch(),
                "expires_at_unix": expires_at_unix,
                "entry_seq": entry.body.seq,
                "registry_synced": registry_synced,
            }))?
        );
    } else {
        println!(
            "Issued {scope_str} ACME CertGrant {} for host {} in pen '{}' (seq={}, expires_at={}).",
            grant_id.to_hex(),
            host_pk.to_hex(),
            rec.pen_slug,
            entry.body.seq,
            expires_at_unix,
        );
    }
    Ok(())
}

pub(super) async fn run_subpen(ctx: &CliContext, action: SubpenCommand) -> anyhow::Result<()> {
    match action {
        SubpenCommand::Commit { pen, subpen } => {
            validate_subpen_slug(&subpen)?;
            let store = ClientStore::open(ctx.state_dir.clone())?;
            let Some(rec) = store.find_by_slug(&pen) else {
                bail!("pen '{pen}' not found");
            };
            let subpen_id = SubPenId::generate()?;
            let salt = ScopeSalt::generate()?;
            let commit = compute_dns_scope_commit(&rec.group_id, &subpen, &salt)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "group_id": rec.group_id.to_hex(),
                    "subpen_id": subpen_id.to_hex(),
                    "subpen_slug": subpen,
                    "scope_salt": salt.to_hex(),
                    "dns_scope_commit": commit.to_hex(),
                }))?
            );
            Ok(())
        }
        SubpenCommand::Create {
            pen,
            subpen,
            admin_device,
            offline,
        } => {
            validate_subpen_slug(&subpen)?;
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let Some(rec) = store.find_by_slug(&pen).cloned() else {
                bail!("pen '{pen}' not found");
            };
            let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
            let sk_owner = load_owner_secret_key(&keychain, rec.group_id)?;

            let (mut state, client_opt) = sync_owner_log_or_local(
                &mut store,
                &rec,
                &sk_owner,
                ctx.allow_insecure_http,
                offline,
            )
            .await?;

            let admin_pk = match admin_device {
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
            let dns_scope_commit = compute_dns_scope_commit(&rec.group_id, &subpen, &salt)?;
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
            let dir = updated_rec.directory.get_or_insert_with(|| DirectorySnapshot {
                pen_name: updated_rec.pen_slug.clone(),
                pen_slug: updated_rec.pen_slug.clone(),
                ..Default::default()
            });
            dir.subpens.insert(
                subpen_id,
                SubPenProfile {
                    name: subpen.clone(),
                    slug: subpen.clone(),
                    scope_salt: salt,
                },
            );
            store.upsert_pen(updated_rec)?;
            store.save_pen_authority_log(&state)?;

            if ctx.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "group_id": rec.group_id.to_hex(),
                        "subpen_id": subpen_id.to_hex(),
                        "subpen_slug": subpen,
                        "scope_salt": salt.to_hex(),
                        "dns_scope_commit": dns_scope_commit.to_hex(),
                        "entry_seq": entry.body.seq,
                        "registry_synced": registry_synced,
                    }))?
                );
            } else {
                println!(
                    "Created Sub-Pen '{subpen}' (subpen_id={}, seq={}, registry_synced={}).",
                    subpen_id.to_hex(),
                    entry.body.seq,
                    registry_synced,
                );
            }
            Ok(())
        }
    }
}

pub(super) fn run_share(ctx: &CliContext, action: ShareCommand) -> anyhow::Result<()> {
    match action {
        ShareCommand::Url {
            pen,
            share,
            subpen,
            apex,
        } => {
            let label = ShareLabel::new(&share, subpen.as_deref(), &pen)?;
            let fqdn = label.to_fqdn(&apex)?;
            let url = format!("https://{fqdn}/");
            if ctx.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "fqdn": fqdn,
                        "url": url,
                    }))?
                );
            } else {
                println!("{url}");
            }
            Ok(())
        }
        ShareCommand::Pac {
            pen,
            port,
            apex,
            no_fail_closed,
        } => {
            let entry = PacPenEntry::new(pen, apex, port)?;
            let script = generate_static_pac(&[entry], !no_fail_closed)?;
            print!("{script}");
            Ok(())
        }
    }
}
