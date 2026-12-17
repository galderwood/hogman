//! Share catalog, URL, static PAC, Sub-Pen delegation, ACME `CertGrant`, and `hostd`
//! configuration CLI handlers: `share`, `subpen`, `issue-grant`, and `hostd`.

use anyhow::bail;

use hogman_dag::names::{ShareLabel, validate_subpen_slug};
use hogman_dag::{ScopeSalt, SubPenId, compute_dns_scope_commit};

use crate::ops::{
    InitHostdConfigRequest, add_share, create_subpen, init_hostd_config, issue_cert_grant,
    list_shares, remove_share,
};
use crate::pac::{PacPenEntry, generate_static_pac};
use crate::state::{ClientStore, LocalFileKeychain};

use super::{CliContext, HostdCommand, ShareCommand, SubpenCommand};

pub(super) async fn run_issue_grant(
    ctx: &CliContext,
    pen: String,
    host_pubkey: String,
    subpen: Option<String>,
    scope_salt: Option<String>,
    ttl_days: u64,
    offline: bool,
) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
    let out = issue_cert_grant(
        &mut store,
        &keychain,
        &pen,
        &host_pubkey,
        subpen,
        scope_salt,
        ttl_days,
        offline,
        ctx.allow_insecure_http,
    )
    .await?;

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": out.group_id.to_hex(),
                "grant_id": out.grant_id.to_hex(),
                "host_pubkey": out.host_pubkey.to_hex(),
                "signer_pubkey": out.signer_pubkey.to_hex(),
                "scope": out.scope,
                "subpen_id": out.subpen_id.map(|id| id.to_hex()),
                "dns_scope_commit": out.dns_scope_commit.map(|c| c.to_hex()),
                "owner_epoch": out.owner_epoch,
                "expires_at_unix": out.expires_at_unix,
                "entry_seq": out.entry_seq,
                "registry_synced": out.registry_synced,
            }))?
        );
    } else {
        println!(
            "Issued {} ACME CertGrant {} for host {} in pen '{}' (seq={}, expires_at={}).",
            out.scope,
            out.grant_id.to_hex(),
            out.host_pubkey.to_hex(),
            out.pen_slug,
            out.entry_seq,
            out.expires_at_unix,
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
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
            let out = create_subpen(
                &mut store,
                &keychain,
                &pen,
                &subpen,
                admin_device,
                offline,
                ctx.allow_insecure_http,
            )
            .await?;

            if ctx.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "group_id": out.group_id.to_hex(),
                        "subpen_id": out.subpen_id.to_hex(),
                        "subpen_slug": out.subpen_slug,
                        "scope_salt": out.scope_salt.to_hex(),
                        "dns_scope_commit": out.dns_scope_commit.to_hex(),
                        "entry_seq": out.entry_seq,
                        "directory_seq": out.directory_seq,
                        "registry_synced": out.registry_synced,
                    }))?
                );
            } else {
                println!(
                    "Created Sub-Pen '{}' (subpen_id={}, seq={}, dir_seq={}, registry_synced={}).",
                    out.subpen_slug,
                    out.subpen_id.to_hex(),
                    out.entry_seq,
                    out.directory_seq,
                    out.registry_synced,
                );
            }
            Ok(())
        }
    }
}

pub(super) async fn run_share(ctx: &CliContext, action: ShareCommand) -> anyhow::Result<()> {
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
        ShareCommand::Add {
            pen,
            share,
            host_pubkey,
            display_name,
            subpen,
            grant_id,
            offline,
        } => {
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
            let out = add_share(
                &mut store,
                &keychain,
                &pen,
                &share,
                &host_pubkey,
                display_name,
                subpen,
                grant_id,
                offline,
                ctx.allow_insecure_http,
            )
            .await?;

            if ctx.json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!(
                    "Added share '{}' ({}) hosted by {} (dir_seq={}, registry_synced={}).",
                    out.share_key,
                    out.url,
                    out.host_pubkey.to_hex(),
                    out.dir_seq,
                    out.registry_synced,
                );
            }
            Ok(())
        }
        ShareCommand::Remove {
            pen,
            share,
            subpen,
            offline,
        } => {
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
            let out = remove_share(
                &mut store,
                &keychain,
                &pen,
                &share,
                subpen,
                offline,
                ctx.allow_insecure_http,
            )
            .await?;

            if ctx.json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!(
                    "Removed share '{}' ({}) from pen '{}' (dir_seq={}, registry_synced={}).",
                    out.share_key, out.fqdn, out.pen_slug, out.dir_seq, out.registry_synced,
                );
            }
            Ok(())
        }
        ShareCommand::List { pen } => {
            let store = ClientStore::open(ctx.state_dir.clone())?;
            let shares = list_shares(&store, &pen)?;
            if ctx.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "pen": pen,
                        "shares": shares,
                    }))?
                );
            } else if shares.is_empty() {
                println!("No shares configured in pen '{pen}'.");
            } else {
                for s in &shares {
                    println!(
                        "{}  {}  host={}  ({})",
                        s.share_key,
                        s.url,
                        s.host_pubkey.to_hex(),
                        s.display_name
                    );
                }
            }
            Ok(())
        }
    }
}

pub(super) fn run_hostd(ctx: &CliContext, action: HostdCommand) -> anyhow::Result<()> {
    match action {
        HostdCommand::InitConfig {
            pen,
            out,
            key_out,
            acme_ns1,
            acme_dir,
            acme_storage_dir,
            acme_contact,
            bind_addrs,
            force,
        } => {
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
            let res = init_hostd_config(
                &mut store,
                &keychain,
                InitHostdConfigRequest {
                    pen,
                    out_path: out,
                    key_out_path: key_out,
                    acme_ns1,
                    acme_dir,
                    acme_storage_dir,
                    acme_contact,
                    bind_addrs,
                    allow_insecure_http: ctx.allow_insecure_http,
                    force,
                },
            )?;

            if ctx.json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!(
                    "Wrote 0600 hostd config {} and 0600 key {} for pen '{}' (host_pubkey={}).",
                    res.config_path.display(),
                    res.key_path.display(),
                    res.pen_slug,
                    res.host_pubkey.to_hex(),
                );
            }
            Ok(())
        }
    }
}
