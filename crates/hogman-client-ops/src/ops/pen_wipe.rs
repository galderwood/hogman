//! Local pen state wiping for `hogman leave` and post-expiry cleanup (`D-100`).
//!
//! Strictly removes only material belonging to the target `group_id`:
//! - Never touches another pen's state directory, `acme/` state, or keychain slots.
//! - Uses `O_NOFOLLOW | O_NONBLOCK` + zero-overwrite wiping for regular files and never follows symlinks.
//! - Deletes all per-pen keychain slots and (when 0 pens remain) the device transport master seed
//!   and per-user daemon service.
//! - Never logs or prints key material or secrets.

use std::path::Path;

use serde::Serialize;
use tracing::warn;

use hogman_dag::GroupId;

use crate::service::{ServiceEnv, ServiceKind, SystemCommandRunner, uninstall_service};
use crate::state::{
    ClientStore, HotKeySlot, HotKeychainStore, OwnerKeyVaultStore, PenClientRecord,
    wipe_and_remove_private_file, wipe_pen_pobox_doors_locked,
};

/// Upper bound on recursive directory traversal entries when wiping pen directories.
const MAX_WIPE_ENTRIES: usize = 4096;

/// Summary of local files, keychain slots, and per-user services wiped for a pen.
#[derive(Debug, Clone, Serialize)]
pub struct LocalPenWipeReport {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub daemon_service_uninstalled: bool,
    pub master_seed_wiped: bool,
    pub remaining_pens: usize,
}

fn env_var_truthy(name: &str) -> bool {
    std::env::var(name).ok().is_some_and(|v| {
        let trimmed = v.trim();
        !trimmed.is_empty()
            && !trimmed.eq_ignore_ascii_case("0")
            && !trimmed.eq_ignore_ascii_case("false")
            && !trimmed.eq_ignore_ascii_case("no")
    })
}

fn meta_is_symlink_or_reparse_point(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn is_symlink_or_reparse_point(path: &Path) -> std::io::Result<Option<bool>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta_is_symlink_or_reparse_point(&meta))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

fn wipe_file_best_effort(path: &Path) {
    if let Err(err) = wipe_and_remove_private_file(path) {
        warn!(
            path = %path.display(),
            %err,
            "failed wiping local pen file during wipe; continuing cleanup"
        );
    }
}

/// Recursively zero-wipes all regular files inside `dir` (never following symlinks or
/// Windows reparse points/junctions) and removes empty subdirectories plus `dir` itself.
///
/// Returns `true` if traversal hit the `MAX_WIPE_ENTRIES` budget before finishing.
fn wipe_dir_regular_files_and_remove(dir: &Path, budget: &mut usize) -> bool {
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return false,
        Err(err) => {
            warn!(path = %dir.display(), %err, "failed inspecting directory during pen wipe");
            return false;
        }
    };
    if meta_is_symlink_or_reparse_point(&meta) || !meta.file_type().is_dir() {
        warn!(
            path = %dir.display(),
            "refusing to recurse into or remove symlink, reparse point, or non-directory during pen wipe"
        );
        return false;
    }

    let entries = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return false,
        Err(err) => {
            warn!(path = %dir.display(), %err, "failed reading directory during pen wipe");
            return false;
        }
    };

    let mut truncated = false;
    for entry in entries {
        if *budget == 0 {
            warn!(
                path = %dir.display(),
                "reached maximum file traversal budget while wiping directory"
            );
            truncated = true;
            break;
        }
        *budget -= 1;

        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                warn!(path = %dir.display(), %err, "failed reading directory entry during pen wipe");
                continue;
            }
        };
        let path = entry.path();
        let entry_meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                warn!(path = %path.display(), %err, "failed inspecting entry during pen wipe");
                continue;
            }
        };
        if meta_is_symlink_or_reparse_point(&entry_meta) {
            // Never follow symlinks or Windows NTFS junctions/reparse points.
            continue;
        }
        let ft = entry_meta.file_type();
        if ft.is_dir() {
            truncated |= wipe_dir_regular_files_and_remove(&path, budget);
        } else if ft.is_file() {
            wipe_file_best_effort(&path);
        }
    }

    if !truncated && matches!(is_symlink_or_reparse_point(dir), Ok(Some(false))) {
        let _ = std::fs::remove_dir(dir);
    }
    truncated
}

fn try_uninstall_service_best_effort(state_dir: &Path, kind: ServiceKind) -> bool {
    let env = ServiceEnv::from_system(state_dir.to_path_buf());
    let runner = SystemCommandRunner::new();
    match uninstall_service(&env, &runner, kind) {
        Ok(outcome) => outcome.removed,
        Err(err) => {
            warn!(
                service = kind.service_name(),
                %err,
                "failed uninstalling per-user service during pen wipe"
            );
            false
        }
    }
}

fn wipe_pending_ops_for_pen(state_dir: &Path, gid_hex: &str) {
    let pending_dir = state_dir.join("pending");
    let entries = match std::fs::read_dir(&pending_dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => {
            warn!(path = %pending_dir.display(), %err, "failed reading pending dir during pen wipe");
            return;
        }
    };
    let prefix = format!("{gid_hex}-seq");
    let recover_file = format!("{gid_hex}-recover.json");
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if (name_str.starts_with(&prefix) && name_str.ends_with(".json"))
            || name_str == recover_file
        {
            wipe_file_best_effort(&entry.path());
        }
    }
}

fn wipe_pending_invites_for_pen(state_dir: &Path, _gid: &GroupId, gid_hex: &str) {
    let invites_dir = state_dir.join("invites");
    let prefix = format!("{gid_hex}-");
    if let Ok(entries) = std::fs::read_dir(&invites_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.starts_with(&prefix) && name_str.ends_with(".invite.json") {
                let path = entry.path();
                if let Ok(meta) = std::fs::symlink_metadata(&path)
                    && !meta_is_symlink_or_reparse_point(&meta)
                    && meta.file_type().is_file()
                {
                    wipe_file_best_effort(&path);
                }
            }
        }
    }
}

/// Securely wipes all local state, files, pending invites, keychain slots, and (when 0 pens
/// remain) per-user daemon service for `rec`.
pub fn wipe_pen_local_state(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    rec: &PenClientRecord,
    using_default_state_dir: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<LocalPenWipeReport> {
    let gid = rec.group_id;
    let gid_hex = gid.to_hex();
    let state_dir = store.root_dir().to_path_buf();
    let allow_service_uninstall = using_default_state_dir && !env_var_truthy("HOGMAN_NO_SERVICE");

    // 1. Remove `gid` from `client_state.json` FIRST and wipe all pen/log/pending/invite/
    //    keychain artifacts (and master seed if 0 pens remain) while holding exclusive
    //    `.state.lock` so no concurrent writer can observe the pen and re-create wiped state.
    let (_, remaining_pens, (master_seed_wiped, first_keychain_err)) = store
        .remove_pen_and_run_locked(&gid, |remaining_pens, removed_rec, root_dir| {
            let mut first_keychain_err: Option<anyhow::Error> = None;

            // #6610: Zero-wipe any leftover retired `pens/<gid>/wakes.json` BEFORE
            // `wipe_dir_regular_files_and_remove`'s 4096-entry directory traversal budget.
            if let Err(err) = crate::state::cleanup_retired_wakes_file(root_dir, &gid) {
                warn!(
                    group_id = %gid_hex,
                    %err,
                    "refused or failed cleaning up retired wakes.json during local pen wipe"
                );
            }

            // Securely wipe <state_dir>/pens/<gid_hex>/ and remove the directory.
            let pen_dir = root_dir.join("pens").join(&gid_hex);
            let mut budget = MAX_WIPE_ENTRIES;
            if wipe_dir_regular_files_and_remove(&pen_dir, &mut budget) {
                warn!(
                    path = %pen_dir.display(),
                    group_id = %gid_hex,
                    max_entries = MAX_WIPE_ENTRIES,
                    "pen directory wipe stopped at entry budget; inspect and remove remaining files manually"
                );
            }

            // #6610: Zero-wipe any leftover retired `pobox/<gid>/sealed_secrets/` and
            // `pobox/<gid>/agent_results/` BEFORE `wipe_dir_regular_files_and_remove`'s 4096-entry
            // directory traversal budget so retired files never exhaust the wipe budget.
            if let Err(err) = crate::state::cleanup_retired_sealed_secrets_dir(root_dir, &gid) {
                warn!(
                    group_id = %gid_hex,
                    %err,
                    "refused or failed cleaning up retired sealed_secrets/ during local pen wipe"
                );
            }
            if let Err(err) = crate::state::cleanup_retired_agent_results_dir(root_dir, &gid) {
                warn!(
                    group_id = %gid_hex,
                    %err,
                    "refused or failed cleaning up retired agent_results/ during local pen wipe"
                );
            }

            // Securely wipe <state_dir>/pobox/<gid_hex>/ and remove the directory.
            let pobox_dir = root_dir.join("pobox").join(&gid_hex);
            let mut pobox_budget = MAX_WIPE_ENTRIES;
            if wipe_dir_regular_files_and_remove(&pobox_dir, &mut pobox_budget) {
                warn!(
                    path = %pobox_dir.display(),
                    group_id = %gid_hex,
                    max_entries = MAX_WIPE_ENTRIES,
                    "PO Box directory wipe stopped at entry budget; inspect and remove remaining files manually"
                );
            }

            // Securely wipe <state_dir>/logs/<gid_hex>.json.
            let log_path = root_dir.join("logs").join(format!("{gid_hex}.json"));
            wipe_file_best_effort(&log_path);

            // Securely wipe <state_dir>/pending/<gid_hex>-seq*.json.
            wipe_pending_ops_for_pen(root_dir, &gid_hex);

            // Delete all pending invites for gid (without re-acquiring `.state.lock`).
            wipe_pending_invites_for_pen(root_dir, &gid, &gid_hex);

            // Delete ALL active, pending, and sealed owner key artifacts plus hot per-pen slots
            // (attempt every artifact even if one fails).
            if let Err(err) = owner.delete_all_owner_keys_for_pen(gid)
                && first_keychain_err.is_none()
            {
                first_keychain_err = Some(err.into());
            }
            let per_pen_hot_slots = [
                HotKeySlot::DeviceHybridKem(gid),
                HotKeySlot::PenGmk(gid),
            ];
            for slot in &per_pen_hot_slots {
                if let Err(err) = hot.delete_hot_secret(slot)
                    && first_keychain_err.is_none()
                {
                    first_keychain_err = Some(err.into());
                }
            }
            if let Some(err) = wipe_pen_pobox_doors_locked(root_dir, hot, &gid_hex)
                && first_keychain_err.is_none()
            {
                first_keychain_err = Some(err);
            }

            // Clear default_pen in config.json if it matched this pen (caller holds `.state.lock`).
            crate::config::HogmanConfig::clear_default_pen_if_matches_locked(
                root_dir,
                &rec.pen_slug,
                allow_insecure_http,
            );
            if let Some(removed_slug) = removed_rec
                .map(|r| r.pen_slug.as_str())
                .filter(|s| *s != rec.pen_slug)
            {
                crate::config::HogmanConfig::clear_default_pen_if_matches_locked(
                    root_dir,
                    removed_slug,
                    allow_insecure_http,
                );
            }

            // If 0 pens remain, wipe device transport master seed while still holding exclusive lock.
            let mut master_seed_wiped = false;
            if remaining_pens.is_empty() {
                match hot.delete_hot_secret(&HotKeySlot::DeviceTransportMasterSeed) {
                    Ok(()) => master_seed_wiped = true,
                    Err(err) if first_keychain_err.is_none() => {
                        first_keychain_err = Some(err.into());
                    }
                    Err(_) => {}
                }
            }

            Ok((master_seed_wiped, first_keychain_err))
        })?;

    // 2. Run OS service-manager subprocesses (`launchctl`/`systemctl`/`schtasks`) AFTER
    //    releasing `.state.lock`.
    let mut daemon_service_uninstalled = false;
    if remaining_pens == 0 && allow_service_uninstall {
        daemon_service_uninstalled =
            try_uninstall_service_best_effort(&state_dir, ServiceKind::Daemon);
    }

    if let Some(err) = first_keychain_err {
        return Err(err);
    }

    Ok(LocalPenWipeReport {
        group_id: gid,
        pen_slug: rec.pen_slug.clone(),
        daemon_service_uninstalled,
        master_seed_wiped,
        remaining_pens,
    })
}
