use std::path::Path;

use crate::state::{ClientStore, KeychainSlot, PenLifecycleStatus};

use super::types::{CheckStatus, DoctorCheck};

/// Inspects local client state, quarantine/equivocation status, CertGrant expiry (<= 14d),
/// `cert_status.json` health, and stale staged owner recovery keys.
pub(super) fn check_client_state(state_dir: &Path, checks: &mut Vec<DoctorCheck>) {
    match ClientStore::open_readonly(state_dir.to_path_buf()) {
        Ok(store) => {
            let pens: Vec<_> = store.list_pens().into_iter().cloned().collect();
            let mut problem_pens = Vec::new();
            let mut expiring_warnings = Vec::new();
            let now_unix = crate::ops::unix_now_secs();
            for pen in &pens {
                match &pen.status {
                    PenLifecycleStatus::Active => {
                        if let Ok(Some(state)) =
                            store.load_pen_authority_log_readonly(&pen.group_id)
                        {
                            for exp in
                                crate::daemon::collect_expiring_cert_grants(&state, pen, now_unix)
                            {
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
            if problem_pens.is_empty() {
                checks.push(DoctorCheck {
                    name: "client_state".to_string(),
                    status: CheckStatus::Pass,
                    detail: format!("{} pen(s) healthy", pens.len()),
                    remediation: None,
                });
            } else {
                checks.push(DoctorCheck {
                    name: "client_state".to_string(),
                    status: CheckStatus::Warn,
                    detail: format!("attention required: {}", problem_pens.join("; ")),
                    remediation: Some(
                        "Run `hogman recover` with your 24-word phrase after Owner rotation, or remove old revoked pens explicitly."
                            .to_string(),
                    ),
                });
            }

            if expiring_warnings.is_empty() {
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
        Err(err) => checks.push(DoctorCheck {
            name: "client_state".to_string(),
            status: CheckStatus::Fail,
            detail: format!("failed opening client state store: {err}"),
            remediation: Some("Verify permissions on the Hogman state directory.".to_string()),
        }),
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
                    "{} cert_status.json rejected ({err})",
                    pen.pen_slug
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
                "Check `hogman share list` and `hogman-hostd` logs for details.".to_string(),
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
