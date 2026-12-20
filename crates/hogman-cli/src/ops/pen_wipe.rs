//! Local pen state wiping for `hogman leave` and post-expiry cleanup (`D-100`).
//!
//! Strictly removes only material belonging to the target `group_id`:
//! - Never touches another pen's `hostd.json`, host secret key, `acme/` state, or `hostd` service.
//! - Uses `O_NOFOLLOW | O_NONBLOCK` + zero-overwrite wiping for regular files and never follows symlinks.
//! - Deletes all 6 per-pen keychain slots and (when 0 pens remain) the device transport master seed
//!   and per-user daemon service.
//! - Never logs or prints key material or secrets.

use std::path::{Path, PathBuf};

use serde::Serialize;
use tracing::warn;

use hogman_dag::GroupId;

use crate::service::{ServiceEnv, ServiceKind, SystemCommandRunner, uninstall_service};
use crate::state::{
    ClientStore, KeychainSlot, KeychainStore, PenClientRecord,
    read_regular_file_nofollow_bounded_optional, wipe_and_remove_private_file,
};

/// Upper bound when reading `hostd.json` to inspect its `group_id` field (1 MiB).
const MAX_HOSTD_CONFIG_BYTES: usize = 1024 * 1024;
/// Upper bound on recursive directory traversal entries when wiping pen/ACME directories.
const MAX_WIPE_ENTRIES: usize = 4096;

/// Summary of local files, keychain slots, and per-user services wiped for a pen.
#[derive(Debug, Clone, Serialize)]
pub struct LocalPenWipeReport {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub hostd_wiped: bool,
    pub hostd_service_uninstalled: bool,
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

fn resolve_relative_to_config(cfg_path: &Path, target: &str) -> PathBuf {
    let p = PathBuf::from(target);
    if p.is_absolute() {
        p
    } else {
        match cfg_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            Some(parent) => parent.join(p),
            None => p,
        }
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

/// Recursively zero-wipes all regular files inside `dir` (never following symlinks) and
/// removes empty subdirectories plus `dir` itself.
fn wipe_dir_regular_files_and_remove(dir: &Path, budget: &mut usize) {
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => {
            warn!(path = %dir.display(), %err, "failed inspecting directory during pen wipe");
            return;
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        warn!(
            path = %dir.display(),
            "refusing to recurse into symlink or non-directory during pen wipe"
        );
        return;
    }

    let entries = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => {
            warn!(path = %dir.display(), %err, "failed reading directory during pen wipe");
            return;
        }
    };

    for entry in entries {
        if *budget == 0 {
            warn!(
                path = %dir.display(),
                "reached maximum file traversal budget while wiping directory"
            );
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
        let ft = entry_meta.file_type();
        if ft.is_symlink() {
            // Never follow symlinks or delete external targets.
            continue;
        }
        if ft.is_dir() {
            wipe_dir_regular_files_and_remove(&path, budget);
        } else if ft.is_file() {
            wipe_file_best_effort(&path);
        }
    }

    let _ = std::fs::remove_dir(dir);
}

fn try_uninstall_service_best_effort(state_dir: &Path, kind: ServiceKind) -> bool {
    let env = ServiceEnv::from_system(state_dir.to_path_buf());
    let runner = SystemCommandRunner;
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

fn wipe_matching_hostd_config(
    cfg_path: &Path,
    gid_hex: &str,
    state_dir: &Path,
    allow_service_uninstall: bool,
    hostd_service_uninstalled: &mut bool,
) -> bool {
    let bytes = match read_regular_file_nofollow_bounded_optional(cfg_path, MAX_HOSTD_CONFIG_BYTES)
    {
        Ok(Some(b)) => b,
        Ok(None) => return false,
        Err(err) => {
            warn!(
                path = %cfg_path.display(),
                %err,
                "refusing hostd config during pen wipe"
            );
            return false;
        }
    };
    let parsed: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(err) => {
            warn!(
                path = %cfg_path.display(),
                %err,
                "ignoring unparseable hostd config during pen wipe"
            );
            return false;
        }
    };
    let matches_gid = parsed
        .get("group_id")
        .and_then(|v| v.as_str())
        .is_some_and(|s| s.eq_ignore_ascii_case(gid_hex));
    if !matches_gid {
        return false;
    }

    if allow_service_uninstall && !*hostd_service_uninstalled {
        *hostd_service_uninstalled =
            try_uninstall_service_best_effort(state_dir, ServiceKind::Hostd);
    }

    let key_rel = parsed
        .get("host_secret_key_file")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("hostd.key");
    let key_path = resolve_relative_to_config(cfg_path, key_rel);
    wipe_file_best_effort(&key_path);

    let acme_rel = parsed
        .get("acme_storage_dir")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("acme");
    let acme_path = resolve_relative_to_config(cfg_path, acme_rel);
    let mut budget = MAX_WIPE_ENTRIES;
    wipe_dir_regular_files_and_remove(&acme_path, &mut budget);

    wipe_file_best_effort(cfg_path);
    true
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
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with(&prefix) && name_str.ends_with(".json") {
            wipe_file_best_effort(&entry.path());
        }
    }
}

fn wipe_pending_invites_for_pen(store: &ClientStore, gid: &GroupId, gid_hex: &str) {
    match store.list_pending_invites(gid) {
        Ok(invites) => {
            for (invite_id, _) in invites {
                if let Err(err) = store.delete_pending_invite(gid, &invite_id) {
                    warn!(
                        group_id = gid_hex,
                        %err,
                        "failed wiping pending invite during pen wipe"
                    );
                }
            }
        }
        Err(err) => {
            warn!(
                group_id = gid_hex,
                %err,
                "failed listing pending invites strictly; falling back to prefix scan"
            );
            let invites_dir = store.root_dir().join("invites");
            let prefix = format!("{gid_hex}-");
            if let Ok(entries) = std::fs::read_dir(&invites_dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let Some(name_str) = name.to_str() else {
                        continue;
                    };
                    if name_str.starts_with(&prefix) && name_str.ends_with(".invite.json") {
                        wipe_file_best_effort(&entry.path());
                    }
                }
            }
        }
    }
}

/// Securely wipes all local state, files, pending invites, keychain slots, and (when matching
/// or when 0 pens remain) per-user services for `rec`.
pub fn wipe_pen_local_state(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    rec: &PenClientRecord,
    using_default_state_dir: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<LocalPenWipeReport> {
    let gid = rec.group_id;
    let gid_hex = gid.to_hex();
    let state_dir = store.root_dir().to_path_buf();
    let allow_service_uninstall = using_default_state_dir && !env_var_truthy("HOGMAN_NO_SERVICE");

    // 1. Inspect default hostd.json and rec.hostd_config_path; wipe strictly if group_id matches.
    let mut hostd_wiped = false;
    let mut hostd_service_uninstalled = false;
    let default_hostd_cfg = state_dir.join("hostd.json");
    let mut candidate_configs = vec![default_hostd_cfg.clone()];
    if let Some(ref custom_cfg) = rec.hostd_config_path
        && custom_cfg != &default_hostd_cfg
    {
        candidate_configs.push(custom_cfg.clone());
    }
    for cfg_path in candidate_configs {
        if wipe_matching_hostd_config(
            &cfg_path,
            &gid_hex,
            &state_dir,
            allow_service_uninstall,
            &mut hostd_service_uninstalled,
        ) {
            hostd_wiped = true;
        }
    }

    // 2. Securely wipe <state_dir>/pens/<gid_hex>/ and remove the directory.
    let pen_dir = state_dir.join("pens").join(&gid_hex);
    let mut budget = MAX_WIPE_ENTRIES;
    wipe_dir_regular_files_and_remove(&pen_dir, &mut budget);

    // 3. Securely wipe <state_dir>/logs/<gid_hex>.json and its optional .pin.json sidecar.
    let log_path = state_dir.join("logs").join(format!("{gid_hex}.json"));
    wipe_file_best_effort(&log_path);
    let pin_path = state_dir
        .join("logs")
        .join(format!("{gid_hex}.json.pin.json"));
    wipe_file_best_effort(&pin_path);

    // 4. Securely wipe <state_dir>/pending/<gid_hex>-seq*.json.
    wipe_pending_ops_for_pen(&state_dir, &gid_hex);

    // 5. Delete all pending invites for gid.
    wipe_pending_invites_for_pen(store, &gid, &gid_hex);

    // 6. Delete ALL 6 per-pen keychain slots (attempt every slot even if one fails).
    let per_pen_slots = [
        KeychainSlot::owner_key(gid),
        KeychainSlot::pending_owner_key(gid),
        KeychainSlot::owner_kem_key(gid),
        KeychainSlot::pending_owner_kem_key(gid),
        KeychainSlot::device_hybrid_kem(gid),
        KeychainSlot::pen_gmk(gid),
    ];
    let mut first_keychain_err: Option<anyhow::Error> = None;
    for slot in &per_pen_slots {
        if let Err(err) = keychain.delete_secret(slot)
            && first_keychain_err.is_none()
        {
            first_keychain_err = Some(err.into());
        }
    }

    // 7. Remove pen record from client_state.json.
    store.remove_pen(&gid)?;

    // 8. Clear default_pen in config.json if it matched this pen.
    crate::config::clear_default_pen_if_matches(&state_dir, &rec.pen_slug, allow_insecure_http);

    // 9. If 0 pens remain, wipe device transport master seed and uninstall daemon service.
    let remaining_pens = store.list_pens().len();
    let mut master_seed_wiped = false;
    let mut daemon_service_uninstalled = false;
    if remaining_pens == 0 {
        match keychain.delete_secret(&KeychainSlot::device_transport_master_seed()) {
            Ok(()) => master_seed_wiped = true,
            Err(err) if first_keychain_err.is_none() => {
                first_keychain_err = Some(err.into());
            }
            Err(_) => {}
        }
        if allow_service_uninstall {
            daemon_service_uninstalled =
                try_uninstall_service_best_effort(&state_dir, ServiceKind::Daemon);
        }
    }

    if let Some(err) = first_keychain_err {
        return Err(err);
    }

    Ok(LocalPenWipeReport {
        group_id: gid,
        pen_slug: rec.pen_slug.clone(),
        hostd_wiped,
        hostd_service_uninstalled,
        daemon_service_uninstalled,
        master_seed_wiped,
        remaining_pens,
    })
}
