//! Headless password-sealed `HGO1` owner key vault custody operations (`lock`, `passwd`,
//! `unlock-to-file`, `I-137` Phase 1).

use anyhow::bail;
use serde::Serialize;
use zeroize::Zeroizing;

use hogman_client_core::sanitize_cli_display;
use hogman_dag::{Ed25519SecretKey, GroupId, HybridKemKeyPair};

use crate::ops::{load_pending_owner_kem_keypair_opt, load_pending_owner_secret_key_opt};
use crate::state::{
    ClientStore, OwnerCustodyKind, OwnerKeyVault, OwnerKeyVaultStore, UnlockedOwnerKeys,
    UnlockedPendingOwnerKeys, seal_active_hgo1_bundle, seal_pending_hgo1_bundle,
    unseal_active_hgo1_bundle, unseal_pending_hgo1_bundle, validate_new_owner_password,
};

/// Summary returned by [`lock_pens_with_password`].
#[derive(Debug, Clone, Serialize)]
pub struct KeyLockOutcome {
    pub sealed_pens: Vec<String>,
    pub cleaned_leftover_pens: Vec<String>,
    pub already_locked_pens: Vec<String>,
}

/// Summary returned by [`commit_rotated_vault_passwords`] and
/// [`rotate_vault_passwords_with_passwords`].
#[derive(Debug, Clone, Serialize)]
pub struct KeyPasswdOutcome {
    pub rotated_pens: Vec<String>,
}

/// Decrypted active + optional staged pending owner vault material for one pen.
pub struct UnlockedSealedTarget {
    pub gid: GroupId,
    pub slug: String,
    pub active: UnlockedOwnerKeys,
    pub pending: Option<UnlockedPendingOwnerKeys>,
}

impl std::fmt::Debug for UnlockedSealedTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockedSealedTarget")
            .field("gid", &self.gid)
            .field("slug", &self.slug)
            .field("active", &"<redacted>")
            .field("has_pending", &self.pending.is_some())
            .finish()
    }
}

/// Lists all local pens matching `predicate(custody)`, sorted by `pen_slug`, verifying custody
/// consistency on every inspected pen.
pub fn collect_owner_vault_gids(
    store: &ClientStore,
    vault: &OwnerKeyVault,
    predicate: impl Fn(OwnerCustodyKind) -> bool,
) -> anyhow::Result<Vec<GroupId>> {
    let mut pairs: Vec<(String, GroupId)> = Vec::new();
    for rec in store.list_pens() {
        let info = vault.inspect_owner_state(rec.group_id)?;
        info.verify_custody_consistency(&rec.pen_slug, rec.owner_vault_sealed)?;
        if predicate(info.custody) {
            pairs.push((rec.pen_slug.clone(), rec.group_id));
        }
    }
    pairs.sort();
    Ok(pairs.into_iter().map(|(_, gid)| gid).collect())
}

type SealedBundlePair = (Zeroizing<Vec<u8>>, Option<Zeroizing<Vec<u8>>>);
type SealedVaultBatch = (GroupId, String, Zeroizing<Vec<u8>>, Option<Zeroizing<Vec<u8>>>);

fn preseal_and_verify_pen(
    gid: GroupId,
    sk_owner: &Ed25519SecretKey,
    owner_kem: Option<&HybridKemKeyPair>,
    pending: Option<(u64, Option<&Ed25519SecretKey>, Option<&HybridKemKeyPair>)>,
    password: &str,
    label: &str,
) -> anyhow::Result<SealedBundlePair> {
    let active_sealed = seal_active_hgo1_bundle(gid, sk_owner, owner_kem, password)?;
    let verified = unseal_active_hgo1_bundle(gid, &active_sealed, password)?;
    if verified.sk_owner.as_bytes() != sk_owner.as_bytes() {
        bail!("internal error: {label} HGO1 round-trip verification mismatch");
    }
    let pending_sealed = match pending {
        Some((epoch, sk_opt, kem_opt)) => {
            let ps = seal_pending_hgo1_bundle(gid, epoch, sk_opt, kem_opt, password)?;
            let _ = unseal_pending_hgo1_bundle(gid, &ps, password)?;
            Some(ps)
        }
        None => None,
    };
    Ok((active_sealed, pending_sealed))
}

fn commit_sealed_vault_batches(
    store: &mut ClientStore,
    vault: &OwnerKeyVault,
    batches: Vec<SealedVaultBatch>,
) -> anyhow::Result<Vec<String>> {
    let mut slugs = Vec::with_capacity(batches.len());
    for (gid, slug, active_sealed, pending_sealed) in batches {
        store.mutate_pen_with_locked_post_commit(
            &gid,
            None,
            |r| {
                r.owner_vault_sealed = true;
                Ok(())
            },
            |_, _| {
                vault.write_sealed_active_owner_vault(gid, &active_sealed)?;
                if let Some(ref pend) = pending_sealed {
                    vault.write_sealed_pending_owner_vault(gid, pend)?;
                }
                let _ = vault.wipe_legacy_plaintext_owner_files(gid)?;
                Ok(())
            },
        )?;
        slugs.push(slug);
    }
    Ok(slugs)
}

/// Pre-seals all `HGO1` bundles and verifies round-trip decryption in memory BEFORE acquiring
/// `.state.lock`, then commits `owner-vault-<gid>.key` + `rec.owner_vault_sealed = true`
/// atomically and wipes legacy plaintext files strictly after commit.
pub fn lock_pens_with_password(
    store: &mut ClientStore,
    vault: &OwnerKeyVault,
    target_gids: &[GroupId],
    password: Option<&str>,
) -> anyhow::Result<KeyLockOutcome> {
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
                }
                if info.leftover_plaintext_with_sealed_vault {
                    cleaned_leftover_pens.push(rec.pen_slug);
                } else {
                    already_locked_pens.push(rec.pen_slug);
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
                let pending_sk = load_pending_owner_secret_key_opt(vault, gid)?;
                let pending_kem = load_pending_owner_kem_keypair_opt(vault, gid)?;
                let pending_tuple = if pending_sk.is_none() && pending_kem.is_none() {
                    None
                } else {
                    let epoch = pending_sk
                        .as_ref()
                        .map(|(e, _)| *e)
                        .or_else(|| pending_kem.as_ref().map(|(e, _)| *e))
                        .unwrap_or(rec.owner_epoch + 1);
                    Some((
                        epoch,
                        pending_sk.as_ref().map(|(_, s)| s),
                        pending_kem.as_ref().map(|(_, k)| k),
                    ))
                };
                let (active_sealed, pending_sealed) = preseal_and_verify_pen(
                    gid,
                    &keys.sk_owner,
                    keys.owner_kem.as_ref(),
                    pending_tuple,
                    pw,
                    "",
                )?;
                prepared_locks.push((gid, rec.pen_slug, active_sealed, pending_sealed));
            }
            OwnerCustodyKind::Absent => {
                bail!(
                    "pen '{}' does not hold a local owner key on this device",
                    sanitize_cli_display(&rec.pen_slug)
                );
            }
        }
    }

    let sealed_pens = commit_sealed_vault_batches(store, vault, prepared_locks)?;
    Ok(KeyLockOutcome {
        sealed_pens,
        cleaned_leftover_pens,
        already_locked_pens,
    })
}

/// All-or-nothing pre-verification: unlocks every target pen's sealed active vault (and any
/// staged sealed pending vault) with `old_password`.
pub fn unlock_all_sealed_targets(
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
        let safe_slug = sanitize_cli_display(&rec.pen_slug);
        let info = vault.inspect_owner_state(gid)?;
        info.verify_custody_consistency(&rec.pen_slug, rec.owner_vault_sealed)?;
        if info.custody != OwnerCustodyKind::PasswordSealed {
            bail!("pen '{safe_slug}' is not password-sealed");
        }
        let active = vault
            .unlock_active_vault(gid, old_password)
            .map_err(|err| {
                anyhow::anyhow!(
                    "failed unlocking pen '{safe_slug}' with current owner password ({err}); no pens were modified"
                )
            })?
            .ok_or_else(|| anyhow::anyhow!("sealed owner vault missing for pen '{safe_slug}'"))?;
        let pending = if info.sealed_pending_vault {
            Some(
                vault
                    .unlock_pending_vault(gid, old_password)
                    .map_err(|err| {
                        anyhow::anyhow!(
                            "failed unlocking staged pending owner vault for pen '{safe_slug}' with current owner password ({err}); run 'hogman status --sync --pen {safe_slug}' first"
                        )
                    })?
                    .ok_or_else(|| anyhow::anyhow!("pending owner vault vanished for pen '{safe_slug}'"))?,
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

/// Pre-seals all rotated `HGO1` bundles with fresh salt/nonce, round-trip verifies them in
/// memory, and commits them atomically under `.state.lock`.
pub fn commit_rotated_vault_passwords(
    store: &mut ClientStore,
    vault: &OwnerKeyVault,
    targets: Vec<UnlockedSealedTarget>,
    new_password: &str,
) -> anyhow::Result<KeyPasswdOutcome> {
    validate_new_owner_password(new_password)?;
    let mut resealed = Vec::with_capacity(targets.len());
    for target in targets {
        let pending_tuple = target.pending.as_ref().map(|p| {
            (
                p.target_epoch,
                p.pending_sk_owner.as_ref(),
                p.pending_owner_kem.as_ref(),
            )
        });
        let (active_sealed, pending_sealed) = preseal_and_verify_pen(
            target.gid,
            &target.active.sk_owner,
            target.active.owner_kem.as_ref(),
            pending_tuple,
            new_password,
            "rotated",
        )?;
        resealed.push((target.gid, target.slug, active_sealed, pending_sealed));
    }
    let rotated_pens = commit_sealed_vault_batches(store, vault, resealed)?;
    Ok(KeyPasswdOutcome { rotated_pens })
}

/// Rotates owner vault passwords across `target_gids` (all-or-nothing pre-verification).
pub fn rotate_vault_passwords_with_passwords(
    store: &mut ClientStore,
    vault: &OwnerKeyVault,
    target_gids: &[GroupId],
    old_password: &str,
    new_password: &str,
) -> anyhow::Result<KeyPasswdOutcome> {
    let unlocked = unlock_all_sealed_targets(store, vault, target_gids, old_password)?;
    commit_rotated_vault_passwords(store, vault, unlocked, new_password)
}

/// Decrypts a password-sealed `HGO1` owner vault to an unencrypted `0600` file on disk and
/// wipes the sealed vault atomically under `.state.lock`.
pub fn unlock_pen_to_plaintext_file_with_password(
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
            "pen '{safe_slug}' has a staged pending owner vault; run 'hogman status --sync --pen {safe_slug}' to finalize it before unlocking to plaintext"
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
            vault.delete_sealed_active_owner_vault(group_id)?;
            Ok(())
        },
    )?;
    Ok(())
}
