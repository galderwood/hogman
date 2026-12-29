//! Central interactive owner-vault reconciliation, crash-safe pending promotion, and
//! one-prompt session unlock helper (`I-137` Phase 1).

use std::io::IsTerminal;
use std::path::Path;

use anyhow::bail;
use zeroize::Zeroizing;

use hogman_dag::{Ed25519PublicKey, GroupId};

use crate::CliError;
use crate::state::{
    ClientStore, OwnerCustodyKind, OwnerKeyVaultStore, SessionDeviceKeychains,
    seal_active_hgo1_bundle,
};

use super::terminal::{
    read_password_from_file_or_stdin, read_password_no_echo, sanitize_cli_display,
};

/// Maximum interactive wrong-password retries per CLI invocation.
const MAX_INTERACTIVE_UNLOCK_ATTEMPTS: usize = 3;

/// Source of owner-vault unlock password material for interactive CLI and deterministic tests.
pub(crate) enum PasswordSource<'a> {
    InteractiveOrFile {
        password_file: Option<&'a Path>,
        interactive: bool,
    },
    #[cfg(test)]
    Explicit(Zeroizing<String>),
}

impl<'a> PasswordSource<'a> {
    pub(crate) fn from_cli(password_file: Option<&'a Path>, json: bool) -> Self {
        Self::InteractiveOrFile {
            password_file,
            interactive: std::io::stdin().is_terminal() && !json,
        }
    }
}

/// Outcome of [`reconcile_and_unlock_owner_vault`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnerUnlockOutcome {
    /// Pen owner key is plaintext or absent (no unlock needed).
    NotSealed,
    /// Active owner vault belongs to a retired epoch and `require_active_owner == false`.
    RetiredSkipped,
    /// Active owner vault was already unlocked in this session cache.
    AlreadyUnlocked,
    /// Active owner vault (or staged pending vault promoted to active) was unlocked and cached.
    Unlocked,
}

/// Central interactive owner-vault entry point (`sk_owner_keychain_design.md` §4.2):
///
/// 1. Inspects `owner-vault-<gid>.key` and `pending-owner-vault-<gid>.key` headers without
///    running Argon2id or loading secret bytes.
/// 2. Enforces the persisted `PenClientRecord::owner_vault_sealed` anti-downgrade guard.
/// 3. Warns loudly if leftover plaintext owner files coexist with a sealed vault (`#6044` #2).
/// 4. If a sealed `pending-owner-vault-<gid>.key` matches `effective_pk_owner` (or
///    `effective_owner_ek_hash`), unlocks `pending-owner-vault` directly using the NEW password
///    (never touching any old forgotten active vault!), atomically re-seals into active
///    `owner-vault-<gid>.key` under `.state.lock`, wipes `pending-owner-vault` and any legacy
///    plaintext files, sets `owner_vault_sealed = true`, and caches the unlocked bundle.
/// 5. Otherwise unlocks `owner-vault-<gid>.key` ONCE and caches it in `session.cache()`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn reconcile_and_unlock_owner_vault(
    store: &mut ClientStore,
    session: &SessionDeviceKeychains,
    group_id: GroupId,
    pen_slug: &str,
    rec_owner_vault_sealed: bool,
    effective_pk_owner: Ed25519PublicKey,
    effective_owner_ek_hash: Option<[u8; 32]>,
    require_active_owner: bool,
    pw_source: &PasswordSource<'_>,
) -> anyhow::Result<OwnerUnlockOutcome> {
    let vault = session.owner();
    let info = vault.inspect_owner_state(group_id)?;
    info.verify_custody_consistency(pen_slug, rec_owner_vault_sealed)?;

    let safe_slug = sanitize_cli_display(pen_slug);
    if info.leftover_plaintext_with_sealed_vault && !crate::tui::is_tui_active() {
        eprintln!(
            "Warning: leftover unencrypted plaintext owner key file(s) exist alongside the sealed vault for pen '{safe_slug}'. Run 'hogman key lock --pen {safe_slug}' to wipe them."
        );
    }

    // 1. Check crash-recovery promotion of a staged `pending-owner-vault-<gid>.key`.
    let pending_matches_pk = info
        .staged_sk
        .as_ref()
        .is_some_and(|s| s.sealed && s.pending_pk_owner == Some(effective_pk_owner));
    let pending_matches_ek = effective_owner_ek_hash.is_some()
        && info
            .staged_kem
            .as_ref()
            .is_some_and(|k| k.sealed && k.pending_owner_ek_hash == effective_owner_ek_hash);

    if pending_matches_pk {
        let prompt = format!("Owner password for pending recovery key on pen '{safe_slug}': ");
        let (pw, pending) = unlock_with_retries(pw_source, &prompt, pen_slug, |candidate| {
            vault
                .unlock_pending_vault(group_id, candidate)?
                .ok_or_else(|| {
                    CliError::Config(format!(
                        "pending owner vault vanished while promoting pen '{safe_slug}'"
                    ))
                })
        })?;
        let sk_owner = pending.pending_sk_owner.ok_or_else(|| {
            anyhow::anyhow!("pending owner vault for pen '{safe_slug}' is missing its pending owner key")
        })?;
        if sk_owner.public_key() != effective_pk_owner {
            bail!(
                "pending owner vault key for pen '{safe_slug}' does not match the pen's active owner key"
            );
        }
        let owner_kem = pending.pending_owner_kem;
        // Pre-seal active HGO1 bundle BEFORE taking `.state.lock` (never run Argon2id under lock).
        let active_sealed =
            seal_active_hgo1_bundle(group_id, &sk_owner, owner_kem.as_ref(), &pw)?;
        let _verified = crate::state::unseal_active_hgo1_bundle(group_id, &active_sealed, &pw)?;

        store.mutate_pen_with_locked_post_commit(
            &group_id,
            None,
            |rec| {
                rec.owner_vault_sealed = true;
                Ok(())
            },
            |_, _| {
                vault.write_sealed_active_vault(group_id, &active_sealed)?;
                vault.delete_sealed_pending_vault(group_id)?;
                let _ = vault.wipe_legacy_plaintext_active_owner_files(group_id)?;
                let _ = vault.wipe_legacy_plaintext_pending_owner_files(group_id)?;
                Ok(())
            },
        )?;

        session.cache().insert_unlocked(
            group_id,
            crate::state::UnlockedOwnerKeys {
                sk_owner,
                owner_kem,
            },
        );
        return Ok(OwnerUnlockOutcome::Unlocked);
    }

    // 2. If only a pending KEM matches (legacy `CommitOwnerEk` crash-recovery), unlock active
    //    vault + pending vault and promote merged KEM into active sealed vault.
    if pending_matches_ek && info.custody == OwnerCustodyKind::PasswordSealed {
        let prompt = format!("Owner password for pen '{safe_slug}': ");
        let (pw, (active_keys, pending)) =
            unlock_with_retries(pw_source, &prompt, pen_slug, |candidate| {
                let active = vault
                    .unlock_active_vault(group_id, candidate)?
                    .ok_or_else(|| {
                        CliError::Config(format!(
                            "active owner vault missing while promoting pending KEM on pen '{safe_slug}'"
                        ))
                    })?;
                let pend = vault
                    .unlock_pending_vault(group_id, candidate)?
                    .ok_or_else(|| {
                        CliError::Config(format!(
                            "pending owner vault missing while promoting KEM on pen '{safe_slug}'"
                        ))
                    })?;
                Ok((active, pend))
            })?;
        if active_keys.sk_owner.public_key() != effective_pk_owner {
            bail!("active owner vault key does not match the pen's active owner key");
        }
        let merged_kem = pending.pending_owner_kem.or(active_keys.owner_kem);
        let active_sealed =
            seal_active_hgo1_bundle(group_id, &active_keys.sk_owner, merged_kem.as_ref(), &pw)?;
        store.mutate_pen_with_locked_post_commit(
            &group_id,
            None,
            |rec| {
                rec.owner_vault_sealed = true;
                Ok(())
            },
            |_, _| {
                vault.write_sealed_active_vault(group_id, &active_sealed)?;
                vault.delete_sealed_pending_vault(group_id)?;
                let _ = vault.wipe_legacy_plaintext_pending_owner_files(group_id)?;
                Ok(())
            },
        )?;
        session.cache().insert_unlocked(
            group_id,
            crate::state::UnlockedOwnerKeys {
                sk_owner: active_keys.sk_owner,
                owner_kem: merged_kem,
            },
        );
        return Ok(OwnerUnlockOutcome::Unlocked);
    }

    // 3. Non-sealed pens need no unlock.
    if info.custody != OwnerCustodyKind::PasswordSealed {
        return Ok(OwnerUnlockOutcome::NotSealed);
    }

    // 4. Already unlocked in this process session? Zero prompts & zero Argon2id!
    if session.cache().is_unlocked(group_id) {
        return Ok(OwnerUnlockOutcome::AlreadyUnlocked);
    }

    // 5. Do not prompt retired former owners on mixed member/owner commands (`open`/`close`/`sync`).
    let matches_active = info.active_pk_owner == Some(effective_pk_owner);
    if !matches_active && !require_active_owner {
        return Ok(OwnerUnlockOutcome::RetiredSkipped);
    }

    let prompt = format!("Owner password for pen '{safe_slug}': ");
    let (_pw, unlocked) = unlock_with_retries(pw_source, &prompt, pen_slug, |candidate| {
        vault
            .unlock_active_vault(group_id, candidate)?
            .ok_or_else(|| {
                CliError::Config(format!(
                    "owner vault for pen '{safe_slug}' vanished while unlocking"
                ))
            })
    })?;
    session.cache().insert_unlocked(group_id, unlocked);
    Ok(OwnerUnlockOutcome::Unlocked)
}

/// Convenience helper resolving `effective_pk_owner` and `effective_owner_ek_hash` from the
/// pen's persisted Layer-0 authority log (falling back to `PenClientRecord::pk_owner`) before
/// calling [`reconcile_and_unlock_owner_vault`].
pub(crate) fn reconcile_and_unlock_pen_record(
    store: &mut ClientStore,
    session: &SessionDeviceKeychains,
    group_id: GroupId,
    require_active_owner: bool,
    pw_source: &PasswordSource<'_>,
) -> anyhow::Result<OwnerUnlockOutcome> {
    let rec = store
        .get_pen(&group_id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("pen {} not found in local store", group_id.to_hex()))?;
    let auth_state = store
        .load_pen_authority_log_readonly(&group_id)
        .ok()
        .flatten();
    let effective_pk_owner = auth_state
        .as_ref()
        .map_or(rec.pk_owner, |st| st.pk_owner());
    let effective_owner_ek_hash = auth_state
        .as_ref()
        .and_then(|st| st.owner_ek_hash().copied());
    reconcile_and_unlock_owner_vault(
        store,
        session,
        group_id,
        &rec.pen_slug,
        rec.owner_vault_sealed,
        effective_pk_owner,
        effective_owner_ek_hash,
        require_active_owner,
        pw_source,
    )
}

fn unlock_with_retries<T, F>(
    pw_source: &PasswordSource<'_>,
    prompt: &str,
    pen_slug: &str,
    mut try_unlock: F,
) -> anyhow::Result<(Zeroizing<String>, T)>
where
    F: FnMut(&str) -> crate::Result<T>,
{
    let safe_slug = sanitize_cli_display(pen_slug);
    match pw_source {
        #[cfg(test)]
        PasswordSource::Explicit(pw) => {
            let val = try_unlock(pw)?;
            Ok((pw.clone(), val))
        }
        PasswordSource::InteractiveOrFile {
            password_file: Some(path),
            ..
        } => {
            let pw = read_password_from_file_or_stdin(path)?;
            let val = try_unlock(&pw)?;
            Ok((pw, val))
        }
        PasswordSource::InteractiveOrFile {
            password_file: None,
            interactive: false,
        } => {
            bail!(
                "owner vault for pen '{safe_slug}' is password-sealed; pass --password-file <path|-> in non-interactive mode (or run interactively in a terminal)"
            );
        }
        PasswordSource::InteractiveOrFile {
            password_file: None,
            interactive: true,
        } => {
            for attempt in 1..=MAX_INTERACTIVE_UNLOCK_ATTEMPTS {
                let pw = read_password_no_echo(prompt)?;
                match try_unlock(&pw) {
                    Ok(val) => return Ok((pw, val)),
                    Err(CliError::WrongOwnerPassword) => {
                        if attempt < MAX_INTERACTIVE_UNLOCK_ATTEMPTS {
                            eprintln!(
                                "Wrong owner password (attempt {attempt}/{MAX_INTERACTIVE_UNLOCK_ATTEMPTS}); try again."
                            );
                        } else {
                            return Err(CliError::WrongOwnerPassword.into());
                        }
                    }
                    Err(other) => return Err(other.into()),
                }
            }
            Err(CliError::WrongOwnerPassword.into())
        }
    }
}
