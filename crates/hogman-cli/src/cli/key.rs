//! Local owner-key password vault management (`hogman key status|lock|passwd|unlock-to-file`,
//! `I-137` Phase 1).

use std::io::IsTerminal;
use std::path::Path;

use anyhow::bail;
use serde::Serialize;
use zeroize::Zeroizing;

use hogman_dag::GroupId;

use crate::config::resolve_effective_pen_arg;
use crate::ops::{
    load_pending_owner_kem_keypair_opt, load_pending_owner_secret_key_opt, resolve_pen,
};
use crate::state::{
    ClientStore, OwnerCustodyKind, OwnerKeyVault, OwnerKeyVaultStore, UnlockedOwnerKeys,
    open_owner_vault, open_owner_vault_readonly, seal_active_hgo1_bundle,
    seal_pending_hgo1_bundle, unseal_active_hgo1_bundle, unseal_pending_hgo1_bundle,
    validate_new_owner_password,
};

use super::args::KeyCommand;
use super::terminal::{
    read_new_owner_password_interactive, read_password_from_file_or_stdin, read_password_no_echo,
    sanitize_cli_display,
};
use super::{CliContext, note_implicit_pen};

/// Machine-readable row for `hogman key status --json`.
#[derive(Debug, Clone, Serialize)]
pub struct KeyStatusRow {
    pub group_id: String,
    pub pen_slug: String,
    pub local_is_owner: bool,
    pub owner_key_custody: String,
    pub owner_vault_sealed: bool,
    pub anti_downgrade_ok: bool,
    pub leftover_plaintext_files: bool,
    pub staged_pending_vault: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Executes `hogman key <subcommand>`.
pub(super) async fn run_key(ctx: &CliContext, action: KeyCommand) -> anyhow::Result<()> {
    match action {
        KeyCommand::Status { pen } => run_key_status(ctx, pen),
        KeyCommand::Lock { pen, all } => run_key_lock(ctx, pen, all),
        KeyCommand::Passwd { pen, all } => run_key_passwd(ctx, pen, all),
        KeyCommand::UnlockToFile {
            pen,
            i_understand_same_uid_risk,
        } => run_key_unlock_to_file(ctx, pen, i_understand_same_uid_risk),
    }
}

fn run_key_status(ctx: &CliContext, pen: Option<String>) -> anyhow::Result<()> {
    let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
    let vault = open_owner_vault_readonly(&ctx.state_dir);

    let mut recs: Vec<_> = if let Some(ref target) = pen {
        vec![resolve_pen(&store, target)?.clone()]
    } else {
        store.list_pens().into_iter().cloned().collect()
    };
    recs.sort_by(|a, b| a.pen_slug.cmp(&b.pen_slug));

    let mut rows = Vec::with_capacity(recs.len());
    for rec in &recs {
        let effective_pk_owner = store
            .load_pen_authority_log_readonly(&rec.group_id)
            .ok()
            .flatten()
            .map_or(rec.pk_owner, |st| st.pk_owner());
        let info = vault.inspect_owner_state(rec.group_id)?;
        let consistency = info.verify_custody_consistency(&rec.pen_slug, rec.owner_vault_sealed);
        let anti_downgrade_ok = consistency.is_ok();
        let error = consistency
            .err()
            .map(|e| e.to_string())
            .or_else(|| info.active_error.clone())
            .or_else(|| info.staged_sk_error.clone());
        let local_is_owner = info
            .matches_active_owner(&effective_pk_owner)
            .unwrap_or(false);
        rows.push(KeyStatusRow {
            group_id: rec.group_id.to_hex(),
            pen_slug: rec.pen_slug.clone(),
            local_is_owner,
            owner_key_custody: info.custody.as_str().to_owned(),
            owner_vault_sealed: rec.owner_vault_sealed,
            anti_downgrade_ok,
            leftover_plaintext_files: info.leftover_plaintext_with_sealed_vault,
            staged_pending_vault: info.sealed_pending_vault,
            error,
        });
    }

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({ "pens": rows }))?
        );
        return Ok(());
    }

    if rows.is_empty() {
        println!("No local pens found.");
        return Ok(());
    }

    for row in &rows {
        let safe_slug = sanitize_cli_display(&row.pen_slug);
        let owner_badge = if row.local_is_owner {
            "owner"
        } else {
            "member"
        };
        println!("{safe_slug} ({owner_badge}): {}", row.owner_key_custody);
        if let Some(ref err) = row.error {
            println!("  ERROR: {}", sanitize_cli_display(err));
        }
        if row.leftover_plaintext_files {
            println!(
                "  WARNING: leftover unencrypted plaintext owner key file(s) exist alongside sealed vault; run 'hogman key lock --pen {safe_slug}' to wipe them."
            );
        }
        if row.staged_pending_vault {
            println!(
                "  Note: staged pending owner vault awaits promotion; run 'hogman sync --pen {safe_slug}'."
            );
        }
        if row.local_is_owner && row.owner_key_custody == OwnerCustodyKind::PlaintextFile.as_str() {
            println!(
                "  Tip: run 'hogman key lock --pen {safe_slug}' to protect this owner key with a local password."
            );
        }
    }
    Ok(())
}

/// Summary returned by [`lock_pens_with_password`].
#[derive(Debug, Clone, Serialize)]
pub struct KeyLockOutcome {
    pub sealed_pens: Vec<String>,
    pub cleaned_leftover_pens: Vec<String>,
    pub already_locked_pens: Vec<String>,
}

fn run_key_lock(ctx: &CliContext, pen: Option<String>, all: bool) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let vault = open_owner_vault(&ctx.state_dir)?;

    let target_gids: Vec<GroupId> = if all {
        let mut pairs: Vec<(String, GroupId)> = Vec::new();
        for rec in store.list_pens() {
            let info = vault.inspect_owner_state(rec.group_id)?;
            info.verify_custody_consistency(&rec.pen_slug, rec.owner_vault_sealed)?;
            if info.custody != OwnerCustodyKind::Absent {
                pairs.push((rec.pen_slug.clone(), rec.group_id));
            }
        }
        pairs.sort();
        if pairs.is_empty() {
            bail!("no local pens with owner key material found");
        }
        pairs.into_iter().map(|(_, gid)| gid).collect()
    } else {
        let resolved = resolve_effective_pen_arg(&store, &ctx.config, pen.as_deref(), true)?;
        note_implicit_pen(ctx, &resolved);
        let rec = resolve_pen(&store, &resolved.pen)?;
        vec![rec.group_id]
    };

    // Determine whether at least one target pen actually needs sealing (vs only leftover cleanup).
    let mut needs_new_password = false;
    for gid in &target_gids {
        let rec = store
            .get_pen(gid)
            .ok_or_else(|| anyhow::anyhow!("pen {} not found", gid.to_hex()))?;
        let info = vault.inspect_owner_state(*gid)?;
        info.verify_custody_consistency(&rec.pen_slug, rec.owner_vault_sealed)?;
        match info.custody {
            OwnerCustodyKind::PlaintextFile => needs_new_password = true,
            OwnerCustodyKind::PasswordSealed => {}
            OwnerCustodyKind::Absent => {
                bail!(
                    "pen '{}' does not hold a local owner key on this device",
                    sanitize_cli_display(&rec.pen_slug)
                );
            }
        }
    }

    let password_opt = if needs_new_password {
        let pw = resolve_new_password_for_cli(
            ctx.password_file.as_deref(),
            ctx.json,
            "Set local owner password (min 12 chars)",
        )?;
        Some(pw)
    } else {
        None
    };

    let outcome = lock_pens_with_password(
        &mut store,
        &vault,
        &target_gids,
        password_opt.as_deref().map(String::as_str),
    )?;

    if ctx.json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
        return Ok(());
    }

    for slug in &outcome.sealed_pens {
        println!(
            "Locked owner key for pen '{}' into a password-sealed HGO1 vault and wiped legacy plaintext files.",
            sanitize_cli_display(slug)
        );
    }
    for slug in &outcome.cleaned_leftover_pens {
        println!(
            "Wiped leftover unencrypted plaintext owner key file(s) for already-sealed pen '{}'.",
            sanitize_cli_display(slug)
        );
    }
    for slug in &outcome.already_locked_pens {
        println!(
            "Owner key for pen '{}' is already password-sealed.",
            sanitize_cli_display(slug)
        );
    }
    if !outcome.sealed_pens.is_empty() {
        println!(
            "Note: This local owner password protects your owner key on this device. Your 24-word recovery phrase still recovers pen ownership if you ever forget this password."
        );
        println!(
            "Warning: `hogman key lock` seals your existing owner key in place — any backups, filesystem snapshots, or disk copies taken before locking may still contain the old plaintext owner key. Full rotation to a new owner key requires `hogman recover --lock --pen <pen>`."
        );
        println!(
            "Note: On copy-on-write filesystems (APFS/Btrfs/ZFS) and SSDs, previously written plaintext blocks may persist in snapshots/wear-leveling; for future high-sensitivity pens, use `hogman init --lock`."
        );
    }
    Ok(())
}

/// Core testable implementation of `hogman key lock`.
///
/// Pre-seals all `HGO1` bundles and verifies round-trip decryption in memory BEFORE acquiring
/// `.state.lock`, then commits `owner-vault-<gid>.key` + `rec.owner_vault_sealed = true`
/// atomically and wipes legacy plaintext files strictly after commit.
pub(crate) fn lock_pens_with_password(
    store: &mut ClientStore,
    vault: &OwnerKeyVault,
    target_gids: &[GroupId],
    password: Option<&str>,
) -> anyhow::Result<KeyLockOutcome> {
    struct PreparedLock {
        gid: GroupId,
        slug: String,
        active_sealed: Zeroizing<Vec<u8>>,
        pending_sealed: Option<Zeroizing<Vec<u8>>>,
    }

    let mut prepared_locks = Vec::new();
    let mut cleaned_leftover_pens = Vec::new();
    let mut already_locked_pens = Vec::new();

    for &gid in target_gids {
        let rec = store
            .get_pen(&gid)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("pen {} not found", gid.to_hex()))?;
        let info = vault.inspect_owner_state(gid)?;
        info.verify_custody_consistency(&rec.pen_slug, rec.owner_vault_sealed)?;

        match info.custody {
            OwnerCustodyKind::PasswordSealed => {
                if info.leftover_plaintext_with_sealed_vault || !rec.owner_vault_sealed {
                    store.mutate_pen_with_locked_post_commit(
                        &gid,
                        None,
                        |r| {
                            r.owner_vault_sealed = true;
                            Ok(())
                        },
                        |_, _| {
                            let _ = vault.wipe_legacy_plaintext_active_owner_files(gid)?;
                            let _ = vault.wipe_legacy_plaintext_pending_owner_files(gid)?;
                            Ok(())
                        },
                    )?;
                    if info.leftover_plaintext_with_sealed_vault {
                        cleaned_leftover_pens.push(rec.pen_slug.clone());
                    } else {
                        already_locked_pens.push(rec.pen_slug.clone());
                    }
                } else {
                    already_locked_pens.push(rec.pen_slug.clone());
                }
            }
            OwnerCustodyKind::PlaintextFile => {
                let pw = password.ok_or_else(|| {
                    anyhow::anyhow!(
                        "owner password is required to lock pen '{}'",
                        sanitize_cli_display(&rec.pen_slug)
                    )
                })?;
                validate_new_owner_password(pw)?;

                let keys = vault
                    .load_plaintext_active_owner_keys(gid)?
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "plaintext owner key disappeared while locking pen '{}'",
                            sanitize_cli_display(&rec.pen_slug)
                        )
                    })?;
                // Pre-seal & verify round-trip in memory BEFORE acquiring `.state.lock`.
                let active_sealed =
                    seal_active_hgo1_bundle(gid, &keys.sk_owner, keys.owner_kem.as_ref(), pw)?;
                let verified = unseal_active_hgo1_bundle(gid, &active_sealed, pw)?;
                if verified.sk_owner.as_bytes() != keys.sk_owner.as_bytes() {
                    bail!("internal error: HGO1 round-trip verification mismatch");
                }

                // If plaintext pending recovery keys also exist, seal them into pending-owner-vault too.
                let pending_sk = load_pending_owner_secret_key_opt(vault, gid)?;
                let pending_kem = load_pending_owner_kem_keypair_opt(vault, gid)?;
                let pending_sealed = match (pending_sk, pending_kem) {
                    (None, None) => None,
                    (sk_opt, kem_opt) => {
                        let epoch = sk_opt
                            .as_ref()
                            .map(|(e, _)| *e)
                            .or_else(|| kem_opt.as_ref().map(|(e, _)| *e))
                            .unwrap_or(rec.owner_epoch + 1);
                        let sealed = seal_pending_hgo1_bundle(
                            gid,
                            epoch,
                            sk_opt.as_ref().map(|(_, s)| s),
                            kem_opt.as_ref().map(|(_, k)| k),
                            pw,
                        )?;
                        let _ = unseal_pending_hgo1_bundle(gid, &sealed, pw)?;
                        Some(sealed)
                    }
                };

                prepared_locks.push(PreparedLock {
                    gid,
                    slug: rec.pen_slug.clone(),
                    active_sealed,
                    pending_sealed,
                });
            }
            OwnerCustodyKind::Absent => {
                bail!(
                    "pen '{}' does not hold a local owner key on this device",
                    sanitize_cli_display(&rec.pen_slug)
                );
            }
        }
    }

    let mut sealed_pens = Vec::with_capacity(prepared_locks.len());
    for item in prepared_locks {
        let gid = item.gid;
        let active_sealed = item.active_sealed;
        let pending_sealed = item.pending_sealed;
        store.mutate_pen_with_locked_post_commit(
            &gid,
            None,
            |r| {
                r.owner_vault_sealed = true;
                Ok(())
            },
            |_, _| {
                vault.write_sealed_active_vault(gid, &active_sealed)?;
                if let Some(ref pend) = pending_sealed {
                    vault.write_sealed_pending_vault(gid, pend)?;
                }
                let _ = vault.wipe_legacy_plaintext_active_owner_files(gid)?;
                let _ = vault.wipe_legacy_plaintext_pending_owner_files(gid)?;
                Ok(())
            },
        )?;
        sealed_pens.push(item.slug);
    }

    Ok(KeyLockOutcome {
        sealed_pens,
        cleaned_leftover_pens,
        already_locked_pens,
    })
}

/// Summary returned by [`rotate_vault_passwords_with_passwords`].
#[derive(Debug, Clone, Serialize)]
pub struct KeyPasswdOutcome {
    pub rotated_pens: Vec<String>,
}

fn run_key_passwd(ctx: &CliContext, pen: Option<String>, all: bool) -> anyhow::Result<()> {
    if ctx.password_file.is_some() {
        bail!(
            "'hogman key passwd' prompts interactively for both current and new owner passwords and does not accept --password-file"
        );
    }
    if !std::io::stdin().is_terminal() {
        bail!("'hogman key passwd' requires an interactive terminal");
    }

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let vault = open_owner_vault(&ctx.state_dir)?;

    let target_gids: Vec<GroupId> = if all {
        let mut pairs: Vec<(String, GroupId)> = Vec::new();
        for rec in store.list_pens() {
            let info = vault.inspect_owner_state(rec.group_id)?;
            info.verify_custody_consistency(&rec.pen_slug, rec.owner_vault_sealed)?;
            if info.custody == OwnerCustodyKind::PasswordSealed {
                pairs.push((rec.pen_slug.clone(), rec.group_id));
            }
        }
        pairs.sort();
        if pairs.is_empty() {
            bail!("no password-sealed pens found; run 'hogman key lock' first");
        }
        pairs.into_iter().map(|(_, gid)| gid).collect()
    } else {
        let resolved = resolve_effective_pen_arg(&store, &ctx.config, pen.as_deref(), true)?;
        note_implicit_pen(ctx, &resolved);
        let rec = resolve_pen(&store, &resolved.pen)?;
        let info = vault.inspect_owner_state(rec.group_id)?;
        info.verify_custody_consistency(&rec.pen_slug, rec.owner_vault_sealed)?;
        if info.custody != OwnerCustodyKind::PasswordSealed {
            bail!(
                "pen '{}' is not password-sealed (custody: {}); run 'hogman key lock --pen {}' first",
                sanitize_cli_display(&rec.pen_slug),
                info.custody.as_str(),
                sanitize_cli_display(&rec.pen_slug),
            );
        }
        vec![rec.group_id]
    };

    let current_pw = read_password_no_echo("Current owner password: ")?;
    // Pre-verify old password unlocks ALL target pens BEFORE prompting for the new password!
    let unlocked_all = unlock_all_sealed_targets(&store, &vault, &target_gids, &current_pw)?;

    let new_pw = read_new_owner_password_interactive("New local owner password (min 12 chars)")?;
    let outcome = commit_rotated_vault_passwords(&mut store, &vault, unlocked_all, &new_pw)?;

    if ctx.json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
    } else {
        for slug in &outcome.rotated_pens {
            println!(
                "Updated owner password for pen '{}'.",
                sanitize_cli_display(slug)
            );
        }
    }
    Ok(())
}

struct UnlockedSealedTarget {
    gid: GroupId,
    slug: String,
    active: UnlockedOwnerKeys,
    pending: Option<crate::state::UnlockedPendingOwnerKeys>,
}

fn unlock_all_sealed_targets(
    store: &ClientStore,
    vault: &OwnerKeyVault,
    target_gids: &[GroupId],
    old_password: &str,
) -> anyhow::Result<Vec<UnlockedSealedTarget>> {
    let mut unlocked = Vec::with_capacity(target_gids.len());
    for &gid in target_gids {
        let rec = store
            .get_pen(&gid)
            .ok_or_else(|| anyhow::anyhow!("pen {} not found", gid.to_hex()))?;
        let info = vault.inspect_owner_state(gid)?;
        info.verify_custody_consistency(&rec.pen_slug, rec.owner_vault_sealed)?;
        if info.custody != OwnerCustodyKind::PasswordSealed {
            bail!(
                "pen '{}' is not password-sealed",
                sanitize_cli_display(&rec.pen_slug)
            );
        }
        let active = vault
            .unlock_active_vault(gid, old_password)
            .map_err(|err| {
                anyhow::anyhow!(
                    "failed unlocking pen '{}' with current owner password ({err}); no pens were modified",
                    sanitize_cli_display(&rec.pen_slug)
                )
            })?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "sealed owner vault missing for pen '{}'",
                    sanitize_cli_display(&rec.pen_slug)
                )
            })?;
        let pending = if info.sealed_pending_vault {
            Some(
                vault
                    .unlock_pending_vault(gid, old_password)
                    .map_err(|err| {
                        anyhow::anyhow!(
                            "failed unlocking staged pending owner vault for pen '{}' with current owner password ({err}); run 'hogman sync --pen {}' first",
                            sanitize_cli_display(&rec.pen_slug),
                            sanitize_cli_display(&rec.pen_slug),
                        )
                    })?
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "pending owner vault vanished for pen '{}'",
                            sanitize_cli_display(&rec.pen_slug)
                        )
                    })?,
            )
        } else {
            None
        };
        unlocked.push(UnlockedSealedTarget {
            gid,
            slug: rec.pen_slug.clone(),
            active,
            pending,
        });
    }
    Ok(unlocked)
}

fn commit_rotated_vault_passwords(
    store: &mut ClientStore,
    vault: &OwnerKeyVault,
    targets: Vec<UnlockedSealedTarget>,
    new_password: &str,
) -> anyhow::Result<KeyPasswdOutcome> {
    validate_new_owner_password(new_password)?;

    // Pre-seal ALL rotated bundles (fresh salt + fresh nonce) and round-trip verify BEFORE
    // touching disk or acquiring `.state.lock`.
    let mut resealed = Vec::with_capacity(targets.len());
    for target in targets {
        let active_sealed = seal_active_hgo1_bundle(
            target.gid,
            &target.active.sk_owner,
            target.active.owner_kem.as_ref(),
            new_password,
        )?;
        let verified = unseal_active_hgo1_bundle(target.gid, &active_sealed, new_password)?;
        if verified.sk_owner.as_bytes() != target.active.sk_owner.as_bytes() {
            bail!("internal error: rotated HGO1 round-trip verification mismatch");
        }
        let pending_sealed = match target.pending {
            Some(ref pend) => {
                let ps = seal_pending_hgo1_bundle(
                    target.gid,
                    pend.target_epoch,
                    pend.pending_sk_owner.as_ref(),
                    pend.pending_owner_kem.as_ref(),
                    new_password,
                )?;
                let _ = unseal_pending_hgo1_bundle(target.gid, &ps, new_password)?;
                Some(ps)
            }
            None => None,
        };
        resealed.push((target.gid, target.slug, active_sealed, pending_sealed));
    }

    let mut rotated_pens = Vec::with_capacity(resealed.len());
    for (gid, slug, active_sealed, pending_sealed) in resealed {
        store.mutate_pen_with_locked_post_commit(
            &gid,
            None,
            |r| {
                r.owner_vault_sealed = true;
                Ok(())
            },
            |_, _| {
                vault.write_sealed_active_vault(gid, &active_sealed)?;
                if let Some(ref ps) = pending_sealed {
                    vault.write_sealed_pending_vault(gid, ps)?;
                }
                let _ = vault.wipe_legacy_plaintext_active_owner_files(gid)?;
                let _ = vault.wipe_legacy_plaintext_pending_owner_files(gid)?;
                Ok(())
            },
        )?;
        rotated_pens.push(slug);
    }

    Ok(KeyPasswdOutcome { rotated_pens })
}

/// Core testable implementation of `hogman key passwd` (all-or-nothing pre-verification).
#[cfg(test)]
pub(crate) fn rotate_vault_passwords_with_passwords(
    store: &mut ClientStore,
    vault: &OwnerKeyVault,
    target_gids: &[GroupId],
    old_password: &str,
    new_password: &str,
) -> anyhow::Result<KeyPasswdOutcome> {
    let unlocked = unlock_all_sealed_targets(store, vault, target_gids, old_password)?;
    commit_rotated_vault_passwords(store, vault, unlocked, new_password)
}

fn run_key_unlock_to_file(
    ctx: &CliContext,
    pen: Option<String>,
    i_understand_same_uid_risk: bool,
) -> anyhow::Result<()> {
    if !i_understand_same_uid_risk {
        bail!(
            "refusing to decrypt owner vault to an unencrypted 0600 file on disk without --i-understand-same-uid-risk (any local process running as your OS user can read an unencrypted 0600 owner key file)"
        );
    }
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let vault = open_owner_vault(&ctx.state_dir)?;
    let resolved = resolve_effective_pen_arg(&store, &ctx.config, pen.as_deref(), true)?;
    note_implicit_pen(ctx, &resolved);
    let rec = resolve_pen(&store, &resolved.pen)?.clone();

    let pw = match ctx.password_file.as_deref() {
        Some(path) => read_password_from_file_or_stdin(path)?,
        None if std::io::stdin().is_terminal() && !ctx.json => read_password_no_echo(&format!(
            "Current owner password for pen '{}': ",
            sanitize_cli_display(&rec.pen_slug)
        ))?,
        None => bail!(
            "owner password required to unlock pen '{}'; pass --password-file <path|-> in non-interactive mode",
            sanitize_cli_display(&rec.pen_slug)
        ),
    };

    unlock_pen_to_plaintext_file_with_password(&mut store, &vault, rec.group_id, &pw)?;

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": rec.group_id.to_hex(),
                "pen_slug": rec.pen_slug,
                "owner_key_custody": OwnerCustodyKind::PlaintextFile.as_str(),
            }))?
        );
    } else {
        println!(
            "Unlocked owner key for pen '{}' to an unencrypted 0600 file on disk and wiped the sealed HGO1 vault.",
            sanitize_cli_display(&rec.pen_slug)
        );
    }
    Ok(())
}

/// Core testable implementation of `hogman key unlock-to-file`.
pub(crate) fn unlock_pen_to_plaintext_file_with_password(
    store: &mut ClientStore,
    vault: &OwnerKeyVault,
    group_id: GroupId,
    password: &str,
) -> anyhow::Result<()> {
    let rec = store
        .get_pen(&group_id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("pen {} not found", group_id.to_hex()))?;
    let safe_slug = sanitize_cli_display(&rec.pen_slug);
    let info = vault.inspect_owner_state(group_id)?;
    info.verify_custody_consistency(&rec.pen_slug, rec.owner_vault_sealed)?;
    if info.custody != OwnerCustodyKind::PasswordSealed {
        bail!(
            "pen '{safe_slug}' is not password-sealed (custody: {})",
            info.custody.as_str()
        );
    }
    if info.sealed_pending_vault {
        bail!(
            "pen '{safe_slug}' has a staged pending owner vault; run 'hogman sync --pen {safe_slug}' to finalize it before unlocking to plaintext"
        );
    }
    let unlocked = vault
        .unlock_active_vault(group_id, password)?
        .ok_or_else(|| anyhow::anyhow!("sealed owner vault missing for pen '{safe_slug}'"))?;

    store.mutate_pen_with_locked_post_commit(
        &group_id,
        None,
        |r| {
            r.owner_vault_sealed = false;
            Ok(())
        },
        |_, _| {
            vault.write_plaintext_active_owner_keys(group_id, &unlocked)?;
            vault.delete_sealed_active_vault(group_id)?;
            Ok(())
        },
    )?;
    Ok(())
}

/// Resolves a NEW owner password for `hogman key lock`, `hogman init --lock`, or
/// `hogman recover --lock` from `--password-file` or interactive TTY prompt.
pub(crate) fn resolve_new_password_for_cli(
    password_file: Option<&Path>,
    json: bool,
    prompt_label: &str,
) -> anyhow::Result<Zeroizing<String>> {
    if let Some(path) = password_file {
        let pw = read_password_from_file_or_stdin(path)?;
        validate_new_owner_password(&pw)?;
        return Ok(pw);
    }
    if std::io::stdin().is_terminal() && !json {
        return read_new_owner_password_interactive(prompt_label);
    }
    bail!(
        "setting a local owner password in non-interactive mode requires --password-file <path|->"
    );
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, Instant, SystemTime};

    use hogman_dag::{Ed25519SecretKey, EntryHash, GroupId, HybridKemKeyPair, compute_owner_ek_hash};
    use url::Url;
    use zeroize::Zeroizing;

    use crate::cli::owner_unlock::{
        OwnerUnlockOutcome, PasswordSource, reconcile_and_unlock_owner_vault,
    };
    use crate::doctor::{CheckStatus, DoctorConfig, run_doctor};
    use crate::ops::{store_owner_kem_keypair, store_owner_secret_key};
    use crate::state::{
        ClientStore, OwnerCustodyKind, OwnerKeyAccess, OwnerKeySlot, OwnerKeyVaultStore,
        OwnerUnlockCache, PenClientRecord, SessionDeviceKeychains, UnlockedOwnerKeys,
        open_device_keychains, open_owner_vault, seal_active_hgo1_bundle,
        seal_pending_hgo1_bundle,
    };

    use super::{
        lock_pens_with_password, rotate_vault_passwords_with_passwords,
        unlock_pen_to_plaintext_file_with_password,
    };

    fn unique_temp_dir(label: &str) -> std::path::PathBuf {
        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        std::env::temp_dir().join(format!("hm-hgo1-{label}-{}", hex::encode(rnd)))
    }

    fn seed_plaintext_owned_pen(
        store: &mut ClientStore,
        vault: &crate::state::OwnerKeyVault,
        slug: &str,
    ) -> (GroupId, Ed25519SecretKey, HybridKemKeyPair) {
        let gid = GroupId::generate().unwrap();
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let owner_kem = HybridKemKeyPair::generate().unwrap();
        let rec = PenClientRecord::new_active(
            gid,
            EntryHash::from_bytes([0x11; 32]),
            slug.to_owned(),
            "p.example.net".to_owned(),
            sk_owner.public_key(),
            sk_owner.public_key(),
            sk_owner.public_key(),
            1,
            1,
            1,
            1,
            EntryHash::from_bytes([0x11; 32]),
            Url::parse("https://registry.example").unwrap(),
            Vec::new(),
            None,
        );
        store.upsert_pen(rec).unwrap();
        store_owner_secret_key(vault, gid, &sk_owner).unwrap();
        store_owner_kem_keypair(vault, gid, &owner_kem).unwrap();
        (gid, sk_owner, owner_kem)
    }

    #[test]
    fn owner_unlock_cache_enforces_monotonic_sleep_wall_backward_and_absolute_cap() {
        let gid = GroupId::generate().unwrap();
        let sk = Ed25519SecretKey::generate().unwrap();
        let cache = OwnerUnlockCache::with_timeouts(
            Duration::from_secs(5 * 60),
            Duration::from_secs(30 * 60),
        );
        let t0_mono = Instant::now();
        let t0_wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_750_000_000);

        cache.insert_unlocked_at(
            gid,
            UnlockedOwnerKeys {
                sk_owner: sk.clone(),
                owner_kem: None,
            },
            t0_mono,
            t0_wall,
        );
        // Debug formatting MUST redact secret keys.
        let dbg = format!("{cache:?}");
        assert!(dbg.contains("[REDACTED]"), "debug={dbg}");
        assert!(!dbg.contains(&hex::encode(sk.as_bytes())));

        // Active touches every 2m stay unlocked up to 28m, then lock unconditionally at 30m cap.
        let mut cur_mono = t0_mono;
        let mut cur_wall = t0_wall;
        for _ in 0..14 {
            cur_mono += Duration::from_secs(120);
            cur_wall += Duration::from_secs(120);
            cache.touch_activity_at(cur_mono, cur_wall);
            assert!(cache.get_unlocked_at(gid, cur_mono, cur_wall).is_some());
        }
        // At 30m wall elapsed, absolute cap locks even though last activity was 2m ago!
        cur_mono += Duration::from_secs(120);
        cur_wall += Duration::from_secs(120);
        assert_eq!(cache.purge_if_expired_at(cur_mono, cur_wall), 1);
        assert!(cache.get_unlocked_at(gid, cur_mono, cur_wall).is_none());

        // Laptop lid suspend simulation: monotonic +1s, wall-clock +5m -> MUST lock!
        cache.insert_unlocked_at(
            gid,
            UnlockedOwnerKeys {
                sk_owner: sk.clone(),
                owner_kem: None,
            },
            t0_mono,
            t0_wall,
        );
        assert_eq!(
            cache.purge_if_expired_at(
                t0_mono + Duration::from_secs(1),
                t0_wall + Duration::from_secs(5 * 60),
            ),
            1,
            "sleep jump must auto-lock even when monotonic clock barely advanced"
        );

        // Backward wall-clock jump -> fail closed immediately!
        cache.insert_unlocked_at(
            gid,
            UnlockedOwnerKeys {
                sk_owner: sk,
                owner_kem: None,
            },
            t0_mono,
            t0_wall,
        );
        assert_eq!(
            cache.purge_if_expired_at(
                t0_mono + Duration::from_secs(1),
                t0_wall - Duration::from_secs(10),
            ),
            1,
            "backward wall-clock jump must fail closed and zeroize cached keys"
        );
    }

    #[tokio::test]
    async fn hgo1_key_lock_passwd_leftover_wipe_anti_downgrade_and_unlock_to_file() {
        let dir = unique_temp_dir("lifecycle");
        let mut store = ClientStore::open(dir.clone()).unwrap();
        let vault = open_owner_vault(&dir).unwrap();
        let (gid_a, sk_a, kem_a) = seed_plaintext_owned_pen(&mut store, &vault, "alpha");
        let (gid_b, sk_b, _kem_b) = seed_plaintext_owned_pen(&mut store, &vault, "beta");

        let pw1 = "  correct horse battery 1  ";
        let pw2 = "  second-strong-owner-pw-2  ";

        // 1. Lock both pens with pw1 (spaces preserved!).
        let lock_out = lock_pens_with_password(&mut store, &vault, &[gid_a, gid_b], Some(pw1))
            .expect("lock both pens");
        assert_eq!(lock_out.sealed_pens, vec!["alpha", "beta"]);
        assert!(store.get_pen(&gid_a).unwrap().owner_vault_sealed);
        assert!(store.get_pen(&gid_b).unwrap().owner_vault_sealed);

        // Non-decrypting inspect_owner_state returns exact pk_owner & owner_ek_hash!
        let info_a = vault.inspect_owner_state(gid_a).unwrap();
        assert_eq!(info_a.custody, OwnerCustodyKind::PasswordSealed);
        assert_eq!(info_a.active_pk_owner, Some(sk_a.public_key()));
        assert_eq!(
            info_a.active_owner_ek_hash,
            Some(compute_owner_ek_hash(&kem_a.public_key().unwrap()).unwrap())
        );
        assert!(!info_a.leftover_plaintext_with_sealed_vault);

        // Unattended daemon load returns Locked (never prompts); direct slot load returns OwnerVaultLocked;
        // direct plaintext store refuses to overwrite while sealed vault exists!
        assert!(matches!(
            vault.try_load_unattended(gid_a).unwrap(),
            OwnerKeyAccess::Locked(_)
        ));
        assert!(matches!(
            vault.load_owner_secret(&OwnerKeySlot::OwnerSigningKey(gid_a)),
            Err(crate::CliError::OwnerVaultLocked { .. })
        ));
        assert!(
            vault
                .store_owner_secret(
                    &OwnerKeySlot::OwnerSigningKey(gid_a),
                    crate::state::KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                    sk_a.as_bytes()
                )
                .is_err()
        );

        // 2. Leftover plaintext file alongside sealed vault (#6044 #2): detected by inspect +
        //    doctor (Warn) and cleaned up by re-running `lock_pens_with_password`.
        let leftover_path = vault.dir().join(format!("owner-sk-{}.key", gid_a.to_hex()));
        std::fs::write(&leftover_path, sk_a.as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&leftover_path, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        assert!(
            vault
                .inspect_owner_state(gid_a)
                .unwrap()
                .leftover_plaintext_with_sealed_vault
        );
        let doc_warn = run_doctor(&DoctorConfig {
            state_dir: Some(dir.clone()),
            allow_insecure_http: true,
            ..DoctorConfig::default()
        })
        .await;
        let custody_warn = doc_warn
            .checks
            .iter()
            .find(|c| c.name == "owner_key_custody")
            .expect("owner_key_custody check");
        assert_eq!(custody_warn.status, CheckStatus::Warn);

        let clean_out = lock_pens_with_password(&mut store, &vault, &[gid_a], None).unwrap();
        assert_eq!(clean_out.cleaned_leftover_pens, vec!["alpha"]);
        assert!(!leftover_path.exists());

        // 3. `key passwd --all` all-or-nothing check: rotate beta to pw2 first, then attempt
        //    rotating [alpha, beta] with pw1 -> MUST fail before mutating alpha!
        rotate_vault_passwords_with_passwords(&mut store, &vault, &[gid_b], pw1, pw2).unwrap();
        assert!(
            rotate_vault_passwords_with_passwords(&mut store, &vault, &[gid_a, gid_b], pw1, pw2)
                .is_err()
        );
        // Alpha must still unlock cleanly with pw1 (zero partial rotation).
        assert_eq!(
            vault
                .unlock_active_vault(gid_a, pw1)
                .unwrap()
                .unwrap()
                .sk_owner
                .as_bytes(),
            sk_a.as_bytes()
        );

        // 4. Explicit `unlock-to-file` on beta clears `owner_vault_sealed` and restores plaintext.
        unlock_pen_to_plaintext_file_with_password(&mut store, &vault, gid_b, pw2).unwrap();
        assert!(!store.get_pen(&gid_b).unwrap().owner_vault_sealed);
        assert_eq!(
            vault.inspect_owner_state(gid_b).unwrap().custody,
            OwnerCustodyKind::PlaintextFile
        );
        match vault.try_load_unattended(gid_b).unwrap() {
            OwnerKeyAccess::Unlocked(keys) => assert_eq!(keys.sk_owner.as_bytes(), sk_b.as_bytes()),
            other => panic!("expected Unlocked after unlock-to-file, got {other:?}"),
        }

        // 5. Anti-downgrade tamper check (Crypto P1-1): deleting alpha's sealed vault and
        //    planting plaintext while `owner_vault_sealed == true` MUST fail closed in both
        //    `verify_custody_consistency` and `hogman doctor`!
        vault.delete_sealed_active_vault(gid_a).unwrap();
        store_owner_secret_key(&vault, gid_a, &sk_a).unwrap();
        let tampered_info = vault.inspect_owner_state(gid_a).unwrap();
        assert!(
            tampered_info
                .verify_custody_consistency("alpha", true)
                .is_err(),
            "anti-downgrade guard must fail closed on plaintext downgrade"
        );
        let doc_fail = run_doctor(&DoctorConfig {
            state_dir: Some(dir.clone()),
            allow_insecure_http: true,
            ..DoctorConfig::default()
        })
        .await;
        let custody_fail = doc_fail
            .checks
            .iter()
            .find(|c| c.name == "owner_key_custody")
            .expect("owner_key_custody check");
        assert_eq!(custody_fail.status, CheckStatus::Fail);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_owner_vault_promotes_directly_without_old_forgotten_password() {
        let dir = unique_temp_dir("pending-promote");
        let mut store = ClientStore::open(dir.clone()).unwrap();
        let vault = open_owner_vault(&dir).unwrap();
        let (gid, sk_old, kem_old) = seed_plaintext_owned_pen(&mut store, &vault, "recover-pen");

        // Old active vault sealed under a FORGOTTEN password.
        let forgotten_pw = "forgotten-old-owner-password";
        let old_sealed = seal_active_hgo1_bundle(gid, &sk_old, Some(&kem_old), forgotten_pw).unwrap();
        vault.write_sealed_active_vault(gid, &old_sealed).unwrap();
        vault.wipe_legacy_plaintext_active_owner_files(gid).unwrap();

        // Simulate crash after RotateOwner accepted on registry: new epoch=2 keys staged in
        // `pending-owner-vault` under NEW password, and Layer-0 active pk_owner is `sk_new`.
        let sk_new = Ed25519SecretKey::generate().unwrap();
        let kem_new = HybridKemKeyPair::generate().unwrap();
        let new_ek_hash = compute_owner_ek_hash(&kem_new.public_key().unwrap()).unwrap();
        let new_pw = "brand-new-recovery-password";
        let pending_sealed =
            seal_pending_hgo1_bundle(gid, 2, Some(&sk_new), Some(&kem_new), new_pw).unwrap();
        vault.write_sealed_pending_vault(gid, &pending_sealed).unwrap();

        let cache = Arc::new(OwnerUnlockCache::new());
        let session = SessionDeviceKeychains::new(open_device_keychains(&dir).unwrap(), cache);
        let outcome = reconcile_and_unlock_owner_vault(
            &mut store,
            &session,
            gid,
            "recover-pen",
            true,
            sk_new.public_key(),
            Some(new_ek_hash),
            true,
            &PasswordSource::Explicit(Zeroizing::new(new_pw.to_owned())),
        )
        .expect("pending vault must promote cleanly without old forgotten password");
        assert_eq!(outcome, OwnerUnlockOutcome::Unlocked);

        // Pending vault wiped, active vault now sealed under new_pw, and session cache serves sk_new!
        assert!(!vault.has_sealed_pending_owner_vault(gid).unwrap());
        let info = vault.inspect_owner_state(gid).unwrap();
        assert_eq!(info.custody, OwnerCustodyKind::PasswordSealed);
        assert_eq!(info.active_pk_owner, Some(sk_new.public_key()));
        assert_eq!(info.active_owner_ek_hash, Some(new_ek_hash));
        let loaded_sk = session
            .load_owner_secret(&OwnerKeySlot::OwnerSigningKey(gid))
            .unwrap()
            .unwrap();
        assert_eq!(loaded_sk.as_slice(), sk_new.as_bytes());
        assert_eq!(
            vault
                .unlock_active_vault(gid, new_pw)
                .unwrap()
                .unwrap()
                .sk_owner
                .as_bytes(),
            sk_new.as_bytes()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn password_file_enforces_0600_and_preserves_spaces_stripping_single_newline() {
        let dir = unique_temp_dir("pwfile");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pw.txt");
        std::fs::write(&path, b"  spaced password 123  \r\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Unsafe 0644 MUST fail closed!
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                crate::cli::terminal::read_password_from_file_or_stdin(&path).is_err(),
                "0644 password file must be rejected"
            );
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let pw = crate::cli::terminal::read_password_from_file_or_stdin(&path).unwrap();
        assert_eq!(pw.as_str(), "  spaced password 123  ");

        // Double trailing newline preserves the second newline -> fails new password control check.
        std::fs::write(&path, b"valid-length-pw\n\n").unwrap();
        let pw2 = crate::cli::terminal::read_password_from_file_or_stdin(&path).unwrap();
        assert_eq!(pw2.as_str(), "valid-length-pw\n");
        assert!(crate::state::validate_new_owner_password(&pw2).is_err());

        // Oversized password file (> 1024 B) fails closed without truncation.
        let huge = vec![b'a'; crate::state::MAX_OWNER_PASSWORD_BYTES + 16];
        std::fs::write(&path, &huge).unwrap();
        assert!(crate::cli::terminal::read_password_from_file_or_stdin(&path).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}

