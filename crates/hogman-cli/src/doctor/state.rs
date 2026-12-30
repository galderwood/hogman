use std::path::{Path, PathBuf};

use anyhow::{Context, bail};

use crate::state::{
    ClientStore, OwnerKeyVault, OwnerKeyVaultStore, PenLifecycleStatus, ensure_private_dir,
    open_owner_vault_readonly,
};

use super::types::{CheckStatus, DoctorCheck};

/// Local owner signing key discovered under `<state_dir>/keys/owner-sk-*.key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedPenKeyInfo {
    pub group_id_hex: String,
    pub pen_slug: Option<String>,
}

/// Discovers pens owned by this machine by inspecting `keys/owner-sk-<64-hex>.key` filenames
/// (never reading key bytes) and best-effort resolving pen slugs from `client_state.json`
/// (surviving schema drift such as pre-v0.2.6 fields as well as corrupt/non-JSON state files).
pub fn discover_local_owned_pens(state_dir: &Path) -> Vec<OwnedPenKeyInfo> {
    let mut slug_by_gid: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();

    if let Ok(store) = ClientStore::open_readonly(state_dir.to_path_buf()) {
        for rec in store.list_pens() {
            slug_by_gid.insert(rec.group_id.to_hex(), rec.pen_slug.clone());
        }
    } else {
        // Best-effort raw JSON scan when `client_state.json` fails strict deserialization
        // (e.g. schema drift). Never follows symlinks and caps reads at 32 MiB.
        let state_file = state_dir.join("client_state.json");
        if let Ok(meta) = std::fs::symlink_metadata(&state_file)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_file()
            && meta.len() <= 32 * 1024 * 1024
            && let Ok(bytes) = std::fs::read(&state_file)
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes)
            && let Some(pens_obj) = val.get("pens").and_then(serde_json::Value::as_object)
        {
            for (key, entry) in pens_obj {
                let gid_hex = entry
                    .get("group_id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(key.as_str())
                    .to_ascii_lowercase();
                if let Some(slug) = entry.get("pen_slug").and_then(serde_json::Value::as_str)
                    && !slug.is_empty()
                {
                    slug_by_gid.insert(gid_hex, slug.to_owned());
                }
            }
        }
    }

    let owned_gids = OwnerKeyVault::discover_owned_group_ids(state_dir);

    let mut out: Vec<OwnedPenKeyInfo> = owned_gids
        .into_iter()
        .map(|gid| {
            let pen_slug = slug_by_gid.get(&gid).cloned();
            OwnedPenKeyInfo {
                group_id_hex: gid,
                pen_slug,
            }
        })
        .collect();
    out.sort_by(|a, b| {
        a.pen_slug
            .cmp(&b.pen_slug)
            .then_with(|| a.group_id_hex.cmp(&b.group_id_hex))
    });
    out
}

/// Plan describing an atomic, non-destructive backup-and-reset of a broken Hogman state directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateResetPlan {
    pub state_dir: PathBuf,
    pub backup_dir: PathBuf,
}

/// Verifies that `state_dir` is a real directory owned by the current user (not a symlink or
/// Windows reparse point) before planning or executing a backup-and-reset.
fn verify_reset_source_dir(state_dir: &Path) -> anyhow::Result<()> {
    let meta = match std::fs::symlink_metadata(state_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            bail!(
                "state directory '{}' does not exist; nothing to back up or reset",
                state_dir.display()
            );
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed inspecting state directory '{}'",
                    state_dir.display()
                )
            });
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        bail!(
            "refusing to back up or reset non-directory/symlink state path '{}'",
            state_dir.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let expected_uid = crate::peer_uid::current_uid()
            .map_err(|err| anyhow::anyhow!("failed determining current UID: {err}"))?;
        if meta.uid() != expected_uid {
            bail!(
                "refusing to back up or reset state directory '{}' owned by UID {} (expected UID {expected_uid})",
                state_dir.display(),
                meta.uid()
            );
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            bail!(
                "refusing to back up or reset reparse-point state path '{}'",
                state_dir.display()
            );
        }
    }
    Ok(())
}

/// Validates `state_dir` fail-closed and constructs a collision-resistant sibling backup path
/// without modifying disk.
pub fn plan_state_dir_backup(state_dir: &Path) -> anyhow::Result<StateResetPlan> {
    verify_reset_source_dir(state_dir)?;

    let parent = state_dir.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "state directory '{}' has no parent directory for sibling backup",
            state_dir.display()
        )
    })?;
    let base_name = state_dir
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| {
            anyhow::anyhow!(
                "state directory '{}' has an unsupported directory name",
                state_dir.display()
            )
        })?;

    let now = crate::ops::unix_now_secs().max(0);
    let rand_suffix: [u8; 4] = hogman_dag::crypto::random_bytes().map_err(|err| {
        anyhow::anyhow!("CSPRNG failed generating backup directory suffix: {err}")
    })?;
    let backup_dir = parent.join(format!(
        "{base_name}.backup-{now}-{}",
        hex::encode(rand_suffix)
    ));
    match std::fs::symlink_metadata(&backup_dir) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Ok(_) => {
            bail!(
                "refusing backup: destination '{}' already exists",
                backup_dir.display()
            );
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed checking backup destination '{}'",
                    backup_dir.display()
                )
            });
        }
    }

    Ok(StateResetPlan {
        state_dir: state_dir.to_path_buf(),
        backup_dir,
    })
}

/// Atomically moves `plan.state_dir` to `plan.backup_dir` (preserving all existing files, keys,
/// and logs without deleting anything) and creates a fresh private `0700` `plan.state_dir`.
pub fn backup_and_reset_state_dir(plan: &StateResetPlan) -> anyhow::Result<()> {
    verify_reset_source_dir(&plan.state_dir)?;
    match std::fs::symlink_metadata(&plan.backup_dir) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Ok(_) => {
            bail!(
                "refusing backup: destination '{}' already exists",
                plan.backup_dir.display()
            );
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed checking backup destination '{}'",
                    plan.backup_dir.display()
                )
            });
        }
    }

    std::fs::rename(&plan.state_dir, &plan.backup_dir).with_context(|| {
        format!(
            "failed moving '{}' to backup directory '{}'",
            plan.state_dir.display(),
            plan.backup_dir.display()
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) =
            std::fs::set_permissions(&plan.backup_dir, std::fs::Permissions::from_mode(0o700))
        {
            tracing::warn!(
                path = %plan.backup_dir.display(),
                %err,
                "failed setting 0700 permissions on state backup directory"
            );
            return Err(err).with_context(|| {
                format!(
                    "backup saved at '{}', but failed setting 0700 permissions on backup directory",
                    plan.backup_dir.display()
                )
            });
        }
    }

    ensure_private_dir(&plan.state_dir).with_context(|| {
        format!(
            "backup saved at '{}', but failed creating fresh state directory '{}'",
            plan.backup_dir.display(),
            plan.state_dir.display()
        )
    })?;
    Ok(())
}

/// Inspects local client state, quarantine/equivocation status, CertGrant expiry (<= 14d),
/// `cert_status.json` health, and stale staged owner recovery keys.
pub(super) fn check_client_state(state_dir: &Path, checks: &mut Vec<DoctorCheck>) {
    match ClientStore::open_readonly(state_dir.to_path_buf()) {
        Ok(store) => {
            let pens: Vec<_> = store.list_pens().into_iter().cloned().collect();
            let mut problem_pens = Vec::new();
            let mut authority_log_failures = Vec::new();
            let mut authority_log_warnings = Vec::new();
            let mut expiring_warnings = Vec::new();
            let mut sealed_expiring_failures = Vec::new();
            let owner_vault = open_owner_vault_readonly(state_dir);
            let now_unix = crate::ops::unix_now_secs();
            for pen in &pens {
                match &pen.status {
                    PenLifecycleStatus::Active => {
                        match store.load_pen_authority_log_readonly(&pen.group_id) {
                            Ok(Some(state)) => {
                                let is_sealed_active_owner = owner_vault
                                    .inspect_owner_state(pen.group_id)
                                    .ok()
                                    .is_some_and(|info| {
                                        info.custody
                                            == crate::state::OwnerCustodyKind::PasswordSealed
                                            && info
                                                .matches_active_owner(&state.pk_owner())
                                                .unwrap_or(false)
                                    });
                                let safe_slug = crate::cli::sanitize_cli_display(&pen.pen_slug);
                                for exp in crate::daemon::collect_expiring_cert_grants(
                                    &state,
                                    pen,
                                    Some(state_dir),
                                    now_unix,
                                ) {
                                    let host_fp =
                                        crate::ops::format_device_fingerprint(&exp.host_pubkey);
                                    let status_desc = if exp.remaining_secs <= 0 {
                                        "expired".to_owned()
                                    } else {
                                        let days = (exp.remaining_secs + 86_399) / 86_400;
                                        format!("expires in <= {days}d")
                                    };
                                    let item = format!(
                                        "{safe_slug} host {host_fp} ({}) {status_desc}",
                                        exp.scope_label
                                    );
                                    if is_sealed_active_owner
                                        && exp.remaining_secs
                                            < crate::daemon::EXPIRING_GRANT_SEALED_FAIL_THRESHOLD_SECS
                                    {
                                        sealed_expiring_failures.push(item);
                                    } else {
                                        expiring_warnings.push(item);
                                    }
                                }
                            }
                            Ok(None) => {
                                if pen.head_seq > 0 {
                                    let log_path = store.authority_log_path(&pen.group_id);
                                    authority_log_warnings.push(format!(
                                        "{}: missing authority log '{}' (expected head_seq={})",
                                        pen.pen_slug,
                                        log_path.display(),
                                        pen.head_seq
                                    ));
                                }
                            }
                            Err(err) => {
                                let log_path = store.authority_log_path(&pen.group_id);
                                authority_log_failures.push(format!(
                                    "{}: '{}' failed to load ({err})",
                                    pen.pen_slug,
                                    log_path.display()
                                ));
                            }
                        }
                    }
                    PenLifecycleStatus::Quarantined { reason, .. } => {
                        problem_pens.push(format!("{} (quarantined: {reason})", pen.pen_slug));
                    }
                    PenLifecycleStatus::Frozen { equiv_seq } => {
                        problem_pens.push(format!(
                            "{} (frozen: equivocation at seq {equiv_seq})",
                            pen.pen_slug
                        ));
                    }
                    PenLifecycleStatus::PendingDelete {
                        delete_seq,
                        delete_at_unix,
                        ..
                    } => {
                        let when = match delete_at_unix {
                            Some(ts) => format!(", purge at unix {ts}"),
                            None => String::new(),
                        };
                        problem_pens.push(format!(
                            "{} (pending delete at seq {delete_seq}{when} — cancel with `hogman pen cancel-delete {}`)",
                            pen.pen_slug, pen.pen_slug
                        ));
                    }
                }
            }
            let has_authority_log_failures = !authority_log_failures.is_empty();
            if has_authority_log_failures {
                let mut combined = authority_log_failures;
                combined.extend(problem_pens);
                combined.extend(authority_log_warnings);
                checks.push(DoctorCheck {
                    name: "client_state".to_string(),
                    status: CheckStatus::Fail,
                    detail: format!(
                        "authority log / local state error(s) detected: {}",
                        combined.join("; ")
                    ),
                    remediation: Some(
                        "Run `hogman sync` to re-fetch verified logs, or `hogman doctor --reset-state` to back up and reset broken local state."
                            .to_string(),
                    ),
                });
            } else if !problem_pens.is_empty() || !authority_log_warnings.is_empty() {
                let mut combined = problem_pens;
                combined.extend(authority_log_warnings);
                checks.push(DoctorCheck {
                    name: "client_state".to_string(),
                    status: CheckStatus::Warn,
                    detail: format!("attention required: {}", combined.join("; ")),
                    remediation: Some(
                        "Run `hogman sync` to refresh missing logs, `hogman recover` with your 24-word phrase after Owner rotation, or remove old revoked pens explicitly."
                            .to_string(),
                    ),
                });
            } else {
                checks.push(DoctorCheck {
                    name: "client_state".to_string(),
                    status: CheckStatus::Pass,
                    detail: format!("{} pen(s) healthy", pens.len()),
                    remediation: None,
                });
            }

            if !sealed_expiring_failures.is_empty() {
                let mut detail = format!(
                    "CertGrant urgent renewal required (< 7d on password-sealed owner vault; unattended renewal disabled): {}",
                    sealed_expiring_failures.join("; ")
                );
                if !expiring_warnings.is_empty() {
                    detail.push_str(&format!(
                        "; additional <= 14d warnings: {}",
                        expiring_warnings.join("; ")
                    ));
                }
                checks.push(DoctorCheck {
                    name: "cert_grants".to_string(),
                    status: CheckStatus::Fail,
                    detail,
                    remediation: Some(
                        "Password-sealed owner vaults cannot auto-renew CertGrants unattended. Run `hogman grant renew --pen <slug>` interactively to renew before expiry."
                            .to_string(),
                    ),
                });
            } else if expiring_warnings.is_empty() {
                if !has_authority_log_failures {
                    checks.push(DoctorCheck {
                        name: "cert_grants".to_string(),
                        status: CheckStatus::Pass,
                        detail: "no active host CertGrants expiring within 14 days".to_string(),
                        remediation: None,
                    });
                } else {
                    checks.push(DoctorCheck {
                        name: "cert_grants".to_string(),
                        status: CheckStatus::Warn,
                        detail: "skipped CertGrant expiry check for pen(s) with unreadable authority logs"
                            .to_string(),
                        remediation: Some(
                            "Resolve the `client_state` authority log failure above first."
                                .to_string(),
                        ),
                    });
                }
            } else {
                checks.push(DoctorCheck {
                    name: "cert_grants".to_string(),
                    status: CheckStatus::Warn,
                    detail: format!(
                        "CertGrant renewal needed (<= 14d): {}",
                        expiring_warnings.join("; ")
                    ),
                    remediation: Some(
                        "Ensure `hogman daemon` is running on the owner device for auto-renewal, or run `hogman grant renew`."
                            .to_string(),
                    ),
                });
            }

            check_share_certs(state_dir, &pens, now_unix, checks);
            check_legacy_dials_files(state_dir, &pens, checks);
            check_layer1_identity_and_share_conflicts(&store, &pens, now_unix, checks);
            check_staged_recovery_keys(state_dir, &pens, checks);
            check_owner_key_custody(state_dir, &pens, checks);
            check_hot_key_backend(state_dir, checks);
        }
        Err(err) => {
            let state_file = state_dir.join("client_state.json");
            let err_str = err.to_string();
            let remediation = if matches!(err, crate::CliError::CorruptState(_)) {
                format!(
                    "Local state file '{}' cannot be parsed (for example, corrupt JSON or an incompatible pre-v0.2.6 schema). Stop `hogman daemon` and run `hogman doctor --reset-state` to move '{}' to a timestamped backup directory (do not delete the backup — it holds your owner keys in `keys/`) and start clean.",
                    state_file.display(),
                    state_dir.display()
                )
            } else {
                format!(
                    "Verify permissions on '{}' (0700 dir, 0600 files) and ensure no symlinks exist, or stop `hogman daemon` and run `hogman doctor --reset-state` to back up and reset local state.",
                    state_dir.display()
                )
            };
            checks.push(DoctorCheck {
                name: "client_state".to_string(),
                status: CheckStatus::Fail,
                detail: format!("failed loading '{}': {err_str}", state_file.display()),
                remediation: Some(remediation),
            });
        }
    }
}

/// Local `0600` `cert_status.json` health check (#4441, #4442, #4447, #4450).
fn check_share_certs(
    state_dir: &Path,
    pens: &[crate::state::PenClientRecord],
    now_unix: i64,
    checks: &mut Vec<DoctorCheck>,
) {
    let mut cert_ready_count = 0usize;
    let mut cert_warnings = Vec::new();
    for pen in pens {
        if !matches!(pen.status, PenLifecycleStatus::Active) {
            continue;
        }
        let shares_path = crate::ops::default_shares_file_path(state_dir, &pen.group_id);
        let status_path = crate::ops::default_cert_status_path(&shares_path);
        match crate::ops::load_cert_status_file_optional(&status_path) {
            Ok(Some(file)) => {
                for (fqdn, st) in &file.shares {
                    match st {
                        crate::ops::ShareCertStatus::Ready { .. } => {
                            cert_ready_count += 1;
                        }
                        crate::ops::ShareCertStatus::Minting { .. }
                        | crate::ops::ShareCertStatus::RateLimited { .. }
                        | crate::ops::ShareCertStatus::Error { .. } => {
                            cert_warnings.push(format!("{fqdn}: {}", st.display_summary(now_unix)));
                        }
                    }
                }
            }
            Ok(None) => {}
            Err(err) => {
                cert_warnings.push(format!(
                    "{}: '{}' rejected ({err})",
                    pen.pen_slug,
                    status_path.display()
                ));
            }
        }
    }
    if !cert_warnings.is_empty() {
        checks.push(DoctorCheck {
            name: "share_certs".to_string(),
            status: CheckStatus::Warn,
            detail: format!(
                "share certificate attention needed: {}",
                cert_warnings.join("; ")
            ),
            remediation: Some(
                "Check `hogman share list` and `hogman daemon` logs (or `hogman hostd` logs on a dedicated server) for details."
                    .to_string(),
            ),
        });
    } else if cert_ready_count > 0 {
        checks.push(DoctorCheck {
            name: "share_certs".to_string(),
            status: CheckStatus::Pass,
            detail: format!("{cert_ready_count} share HTTPS certificate(s) ready"),
            remediation: None,
        });
    }
}

/// Surface stale/pending staged owner recovery keys (`#4719`, `#4737`).
fn check_staged_recovery_keys(
    state_dir: &Path,
    pens: &[crate::state::PenClientRecord],
    checks: &mut Vec<DoctorCheck>,
) {
    let vault = open_owner_vault_readonly(state_dir);
    let mut staged_notes = Vec::new();
    for pen in pens {
        match vault.inspect_owner_state(pen.group_id) {
            Ok(info) => {
                staged_notes.extend(
                    info.format_staged_recovery_notes(pen.owner_epoch, Some(&pen.pen_slug)),
                );
            }
            Err(err) => {
                staged_notes.push(format!(
                    "{}: owner vault could not be inspected ({})",
                    pen.pen_slug,
                    crate::cli::sanitize_cli_display(&err.to_string())
                ));
            }
        }
    }
    if !staged_notes.is_empty() {
        checks.push(DoctorCheck {
            name: "staged_recovery_keys".to_string(),
            status: CheckStatus::Warn,
            detail: format!(
                "unlanded staged recovery/encryption key(s) present: {}",
                staged_notes.join("; ")
            ),
            remediation: Some(
                "Run `hogman sync` to reconcile or complete the pending owner rotation / key commitment."
                    .to_string(),
            ),
        });
    } else {
        checks.push(DoctorCheck {
            name: "staged_recovery_keys".to_string(),
            status: CheckStatus::Pass,
            detail: "no stale staged owner recovery or encryption keys".to_string(),
            remediation: None,
        });
    }
}

/// Checks local owner-key custody posture across all pens (`I-137` Phase 1):
/// - Fails loudly on anti-downgrade tamper (`owner_vault_sealed == true` with plaintext-only
///   key material) or corrupt/unreadable sealed vaults.
/// - Warns loudly when leftover legacy plaintext owner files coexist with a sealed `HGO1` vault.
/// - Surfaces a clean non-alarming pass + optional `hogman key lock` tip for plaintext owners.
fn check_owner_key_custody(
    state_dir: &Path,
    pens: &[crate::state::PenClientRecord],
    checks: &mut Vec<DoctorCheck>,
) {
    let vault = open_owner_vault_readonly(state_dir);
    let mut tamper_or_corrupt = Vec::new();
    let mut leftover_plaintext = Vec::new();
    let mut sealed_count = 0usize;
    let mut plaintext_count = 0usize;

    for pen in pens {
        let safe_slug = crate::cli::sanitize_cli_display(&pen.pen_slug);
        match vault.inspect_owner_state(pen.group_id) {
            Ok(info) => {
                if let Err(err) =
                    info.verify_custody_consistency(&pen.pen_slug, pen.owner_vault_sealed)
                {
                    tamper_or_corrupt.push(format!(
                        "{safe_slug}: {}",
                        crate::cli::sanitize_cli_display(&err.to_string())
                    ));
                    continue;
                }
                if info.leftover_plaintext_with_sealed_vault {
                    leftover_plaintext.push(safe_slug.clone());
                }
                match info.custody {
                    crate::state::OwnerCustodyKind::PasswordSealed => sealed_count += 1,
                    crate::state::OwnerCustodyKind::PlaintextFile => plaintext_count += 1,
                    crate::state::OwnerCustodyKind::Absent => {}
                }
            }
            Err(err) => {
                tamper_or_corrupt.push(format!(
                    "{safe_slug}: {}",
                    crate::cli::sanitize_cli_display(&err.to_string())
                ));
            }
        }
    }

    if !tamper_or_corrupt.is_empty() {
        checks.push(DoctorCheck {
            name: "owner_key_custody".to_string(),
            status: CheckStatus::Fail,
            detail: format!(
                "owner vault custody integrity failure: {}",
                tamper_or_corrupt.join("; ")
            ),
            remediation: Some(
                "Investigate local tampering/corruption in `<state_dir>/keys/`. Restore your sealed `owner-vault-*.key` or run `hogman recover --pen <slug>` with your 24-word recovery phrase."
                    .to_string(),
            ),
        });
    } else if !leftover_plaintext.is_empty() {
        checks.push(DoctorCheck {
            name: "owner_key_custody".to_string(),
            status: CheckStatus::Warn,
            detail: format!(
                "leftover unencrypted plaintext owner key file(s) exist alongside sealed vault(s) for pen(s): {}",
                leftover_plaintext.join(", ")
            ),
            remediation: Some(
                "Run `hogman key lock --all` (or `hogman key lock --pen <slug>`) to zero-wipe the leftover plaintext owner key files."
                    .to_string(),
            ),
        });
    } else if sealed_count > 0 && plaintext_count == 0 {
        checks.push(DoctorCheck {
            name: "owner_key_custody".to_string(),
            status: CheckStatus::Pass,
            detail: format!(
                "{sealed_count} owned pen(s) protected by password-sealed HGO1 owner vault"
            ),
            remediation: None,
        });
    } else if plaintext_count > 0 {
        let sealed_part = if sealed_count > 0 {
            format!("{sealed_count} password-sealed, ")
        } else {
            String::new()
        };
        checks.push(DoctorCheck {
            name: "owner_key_custody".to_string(),
            status: CheckStatus::Pass,
            detail: format!(
                "{sealed_part}{plaintext_count} owned pen(s) using local 0600 plaintext owner key file(s) (optional: run `hogman key lock` to protect with a local owner password)"
            ),
            remediation: None,
        });
    } else {
        checks.push(DoctorCheck {
            name: "owner_key_custody".to_string(),
            status: CheckStatus::Pass,
            detail: "no local owner keys stored on this device".to_string(),
            remediation: None,
        });
    }
}

/// Reports the active hot-keychain storage backend (`I-137` Phase 2A).
///
/// On Windows, also inspects existing hot-key slot files under `<state_dir>/keys/` (strictly
/// read-only, non-reparse, without decrypting):
/// - Files carrying a non-empty `HGDP1` DPAPI envelope pass.
/// - Files matching an exact valid legacy plaintext format for that [`HotKeySlot`] emit
///   [`CheckStatus::Warn`] (pending automatic one-time migration on next writable command /
///   daemon start, with the backups / File History / VSS / freed NTFS clusters rotation caveat).
/// - Any unreadable, malformed-header, or invalid/corrupt hot-key file fails closed with
///   [`CheckStatus::Fail`].
fn check_hot_key_backend(state_dir: &Path, checks: &mut Vec<DoctorCheck>) {
    let backend = crate::state::hot_key_backend_name();
    #[cfg(windows)]
    {
        let keys_dir = state_dir.join("keys");
        let mut bad_files = Vec::new();
        let mut pending_migration = Vec::new();
        if let Ok(meta) = std::fs::symlink_metadata(&keys_dir)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_dir()
            && let Ok(entries) = std::fs::read_dir(&keys_dir)
        {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name_str) = name.to_str() else {
                    continue;
                };
                let is_hot_slot_candidate = name_str == "transport-master-seed.key"
                    || ((name_str.starts_with("device-hybrid-kem-")
                        || name_str.starts_with("pen-gmk-")
                        || name_str.starts_with("door-hybrid-kem-"))
                        && name_str.ends_with(".key"));
                if !is_hot_slot_candidate {
                    continue;
                }
                let Some(slot) = crate::state::parse_hot_key_slot_filename(name_str) else {
                    bad_files.push(format!(
                        "{} (malformed hot key slot filename)",
                        crate::cli::sanitize_cli_display(name_str)
                    ));
                    continue;
                };
                match crate::state::read_private_file_bounded_readonly(&entry.path(), 64 * 1024) {
                    Ok(Some(raw)) if raw.starts_with(crate::state::HGDP1_HOT_KEY_MAGIC) => {
                        if raw.len() == crate::state::HGDP1_HOT_KEY_MAGIC.len() {
                            bad_files.push(format!(
                                "{} (corrupt empty HGDP1 DPAPI envelope)",
                                crate::cli::sanitize_cli_display(name_str)
                            ));
                        }
                    }
                    Ok(Some(raw)) => {
                        if crate::state::validate_legacy_hot_key_format(&slot, &raw).is_ok() {
                            pending_migration.push(crate::cli::sanitize_cli_display(&slot.slot_id()));
                        } else {
                            bad_files.push(format!(
                                "{} (corrupt or invalid hot key payload; neither HGDP1 nor valid legacy format)",
                                crate::cli::sanitize_cli_display(name_str)
                            ));
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        bad_files.push(format!(
                            "{} ({})",
                            crate::cli::sanitize_cli_display(name_str),
                            crate::cli::sanitize_cli_display(&err.to_string())
                        ));
                    }
                }
            }
        }
        if !bad_files.is_empty() {
            bad_files.sort();
            checks.push(DoctorCheck {
                name: "hot_key_backend".to_string(),
                status: CheckStatus::Fail,
                detail: format!(
                    "{backend}: hot key file(s) failed HGDP1 DPAPI / legacy format validation: {}",
                    bad_files.join("; ")
                ),
                remediation: Some(
                    "Corrupt or unrecognized Windows hot key files are rejected fail-closed. Run `hogman doctor --reset-state` or re-enroll this device so hot keys are sealed cleanly under Windows DPAPI (`HGDP1`)."
                        .to_string(),
                ),
            });
            return;
        }
        if !pending_migration.is_empty() {
            pending_migration.sort();
            checks.push(DoctorCheck {
                name: "hot_key_backend".to_string(),
                status: CheckStatus::Warn,
                detail: format!(
                    "{backend}: {} legacy plaintext hot key slot(s) pending automatic one-time DPAPI (HGDP1) migration ({})",
                    pending_migration.len(),
                    pending_migration.join(", ")
                ),
                remediation: Some(
                    "Start `hogman daemon` or run a writable `hogman` command (such as `hogman sync`) to migrate these hot keys automatically to Windows DPAPI (`HGDP1`). Note: in-place conversion does not remove older plaintext copies from backups, File History, VSS shadow copies, or freed NTFS clusters; for full cryptographic rotation, run `hogman leave` and re-enroll this device (fresh device keys) and `hogman kick` from the pen owner (rotates GMK)."
                        .to_string(),
                ),
            });
            return;
        }
        checks.push(DoctorCheck {
            name: "hot_key_backend".to_string(),
            status: CheckStatus::Pass,
            detail: format!(
                "{backend} (non-roaming per-user CryptProtectData HGDP1 envelopes under protected current-user/SYSTEM/Administrators DACL)"
            ),
            remediation: None,
        });
    }
    #[cfg(not(windows))]
    {
        let _ = state_dir;
        checks.push(DoctorCheck {
            name: "hot_key_backend".to_string(),
            status: CheckStatus::Pass,
            detail: format!(
                "{backend} (0600 device-local key files inside 0700 keys directory)"
            ),
            remediation: None,
        });
    }
}

/// Checks Layer-1 Phase-B identity format status (`member_ids_active`, `handles_exhausted` +
/// latch date) and multi-host unpinned share-slug conflicts (`#6389` #2) across active pens.
fn check_layer1_identity_and_share_conflicts(
    store: &ClientStore,
    pens: &[crate::state::PenClientRecord],
    now_unix: i64,
    checks: &mut Vec<DoctorCheck>,
) {
    let mut pre_phase_b_pens = Vec::new();
    let mut exhausted_pens = Vec::new();
    let mut conflict_items = Vec::new();

    for pen in pens {
        if !matches!(pen.status, PenLifecycleStatus::Active) {
            continue;
        }
        let safe_slug = crate::cli::sanitize_cli_display(&pen.pen_slug);
        if let Some(ref dir) = pen.directory {
            if dir.handles_exhausted() {
                let latch_desc = dir
                    .handles_exhausted_at_unix
                    .map(|ts| {
                        format!(
                            " (latched {}, unix {ts})",
                            crate::cli::style::format_unix_brief(ts)
                        )
                    })
                    .unwrap_or_default();
                exhausted_pens.push(format!(
                    "{safe_slug}: retired_handles reached 512-entry cap{latch_desc}"
                ));
            } else if !dir.members.is_empty() && !dir.is_phase_b_identity_active() {
                pre_phase_b_pens.push(safe_slug.clone());
            }
        }
        if let Ok(Some(state)) = store.load_pen_authority_log_readonly(&pen.group_id) {
            for conflict in crate::ops::detect_share_slug_conflicts(&state, pen, now_unix) {
                let safe_share = crate::cli::sanitize_cli_display(&conflict.share_slug);
                if conflict.pinned_host.is_none() && !conflict.orphaned {
                    conflict_items.push(format!(
                        "{safe_slug}/{safe_share}: {} hosts advertising unpinned slug (run `hogman share assign {safe_share} --device <host> --pen {safe_slug}`)",
                        conflict.competing_hosts.len()
                    ));
                } else if conflict.pinned_host.is_some() {
                    conflict_items.push(format!(
                        "{safe_slug}/{safe_share}: shadowed by {} non-pinned host(s)",
                        conflict.competing_hosts.len()
                    ));
                }
            }
        }
    }

    if !exhausted_pens.is_empty() {
        let mut detail = format!(
            "retired handles exhausted (new handles and renames blocked): {}",
            exhausted_pens.join("; ")
        );
        if !pre_phase_b_pens.is_empty() {
            detail.push_str(&format!(
                "; pre-Phase-B format on: {}",
                pre_phase_b_pens.join(", ")
            ));
        }
        checks.push(DoctorCheck {
            name: "member_identity".to_string(),
            status: CheckStatus::Warn,
            detail,
            remediation: Some(
                "Audit handle-keyed app accounts, then run `hogman recover --pen <slug> --clear-retired-handles` on the owner device."
                    .to_string(),
            ),
        });
    } else if !pre_phase_b_pens.is_empty() {
        checks.push(DoctorCheck {
            name: "member_identity".to_string(),
            status: CheckStatus::Pass,
            detail: format!(
                "pre-Phase-B directory format on {} (member_ids_active=false; run `hogman pen upgrade-format --pen <slug>` after updating peers to >= v0.2.14)",
                pre_phase_b_pens.join(", ")
            ),
            remediation: None,
        });
    }

    if !conflict_items.is_empty() {
        checks.push(DoctorCheck {
            name: "share_slug_conflicts".to_string(),
            status: CheckStatus::Warn,
            detail: format!(
                "share slug conflict(s) detected: {}",
                conflict_items.join("; ")
            ),
            remediation: Some(
                "Pen owner can resolve collisions authoritatively with `hogman share assign <slug> --device <host> --pen <slug>`."
                    .to_string(),
            ),
        });
    }
}

/// Warns when a legacy `dials.json` exists alongside an absent `connects.json` (v0.2.15 migration).
fn check_legacy_dials_files(
    state_dir: &Path,
    pens: &[crate::state::PenClientRecord],
    checks: &mut Vec<DoctorCheck>,
) {
    let mut legacy_pens = Vec::new();
    for pen in pens {
        let pen_dir = state_dir.join("pens").join(pen.group_id.to_hex());
        let legacy_dials = pen_dir.join("dials.json");
        let connects_path = crate::daemon::default_connects_file_path(state_dir, &pen.group_id);
        let has_legacy = std::fs::symlink_metadata(&legacy_dials).is_ok();
        let has_connects = std::fs::symlink_metadata(&connects_path).is_ok();
        if has_legacy && !has_connects {
            legacy_pens.push(crate::cli::sanitize_cli_display(&pen.pen_slug));
        }
    }
    if !legacy_pens.is_empty() {
        legacy_pens.sort();
        checks.push(DoctorCheck {
            name: "legacy_dials_json".to_string(),
            status: CheckStatus::Warn,
            detail: format!(
                "legacy dials.json found for pen(s): {}",
                legacy_pens.join(", ")
            ),
            remediation: Some(
                "Migrate [pens.<slug>.dials] -> [pens.<slug>.connects] in hogman.toml and run 'hogman apply' (then remove the obsolete dials.json)."
                    .to_string(),
            ),
        });
    }
}
