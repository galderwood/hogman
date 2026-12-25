use std::path::{Path, PathBuf};

use anyhow::{Context, bail};

use crate::state::{ClientStore, KeychainSlot, PenLifecycleStatus, ensure_private_dir};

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

    let mut owned_gids = std::collections::BTreeSet::new();
    let keys_dir = state_dir.join("keys");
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
            if let Some(hex_gid) = name_str
                .strip_prefix("owner-sk-")
                .and_then(|rest| rest.strip_suffix(".key"))
                && hex_gid.len() == 64
                && hex_gid.bytes().all(|b| b.is_ascii_hexdigit())
            {
                owned_gids.insert(hex_gid.to_ascii_lowercase());
            }
        }
    }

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
            let now_unix = crate::ops::unix_now_secs();
            for pen in &pens {
                match &pen.status {
                    PenLifecycleStatus::Active => {
                        match store.load_pen_authority_log_readonly(&pen.group_id) {
                            Ok(Some(state)) => {
                                for exp in crate::daemon::collect_expiring_cert_grants(
                                    &state, pen, now_unix,
                                ) {
                                    let host_fp =
                                        crate::ops::format_device_fingerprint(&exp.host_pubkey);
                                    let status_desc = if exp.remaining_secs <= 0 {
                                        "expired".to_owned()
                                    } else {
                                        let days = (exp.remaining_secs + 86_399) / 86_400;
                                        format!("expires in <= {days}d")
                                    };
                                    expiring_warnings.push(format!(
                                        "{} host {host_fp} ({}) {status_desc}",
                                        pen.pen_slug, exp.scope_label
                                    ));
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

            if expiring_warnings.is_empty() {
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
                        "Ensure `hogman daemon` is running on the owner device for auto-renewal, or run `hogman issue-grant`."
                            .to_string(),
                    ),
                });
            }

            check_share_certs(state_dir, &pens, now_unix, checks);
            check_staged_recovery_keys(state_dir, &pens, checks);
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
    let mut staged_notes = Vec::new();
    for pen in pens {
        let sk_slot = KeychainSlot::pending_owner_key(pen.group_id);
        let kem_slot = KeychainSlot::pending_owner_kem_key(pen.group_id);
        let sk_path = state_dir
            .join("keys")
            .join(format!("{}.key", sk_slot.slot_id()));
        let kem_path = state_dir
            .join("keys")
            .join(format!("{}.key", kem_slot.slot_id()));
        let inspect_staged = |p: &Path, label: &str| -> Option<String> {
            match crate::state::read_private_file_bounded_readonly(p, 8192) {
                Ok(None) => None,
                Ok(Some(bytes)) => {
                    match bytes.get(0..8).and_then(|s| <[u8; 8]>::try_from(s).ok()) {
                        Some(arr) => {
                            let target_epoch = u64::from_be_bytes(arr);
                            Some(format!(
                                "{}: staged {label} for owner_epoch={target_epoch} (current={})",
                                pen.pen_slug, pen.owner_epoch
                            ))
                        }
                        None => Some(format!(
                            "{}: {label} file is corrupt or truncated (expected >= 8 bytes, got {})",
                            pen.pen_slug,
                            bytes.len()
                        )),
                    }
                }
                Err(err) => Some(format!(
                    "{}: {label} file could not be read safely ({})",
                    pen.pen_slug,
                    crate::cli::sanitize_cli_display(&err.to_string())
                )),
            }
        };
        if let Some(note) = inspect_staged(&sk_path, "pending_owner_key") {
            staged_notes.push(note);
        }
        if let Some(note) = inspect_staged(&kem_path, "pending_owner_kem_key") {
            staged_notes.push(note);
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
