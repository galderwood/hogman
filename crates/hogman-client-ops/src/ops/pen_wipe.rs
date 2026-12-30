//! Local pen state wiping for `hogman leave` and post-expiry cleanup (`D-100`).
//!
//! Strictly removes only material belonging to the target `group_id`:
//! - Never touches another pen's `hostd.json`, host secret key, `acme/` state, or `hostd` service.
//! - Uses `O_NOFOLLOW | O_NONBLOCK` + zero-overwrite wiping for regular files and never follows symlinks.
//! - Deletes all 6 per-pen keychain slots and (when 0 pens remain) the device transport master seed
//!   and per-user daemon service.
//! - Never logs or prints key material or secrets.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use serde::Serialize;
use tracing::warn;

use hogman_dag::GroupId;

use crate::service::{
    ServiceEnv, ServiceKind, ServicePlatform, SystemCommandRunner, uninstall_service,
};
use crate::state::{
    ClientStore, KeychainSlot, KeychainStore, PenClientRecord,
    read_regular_file_nofollow_bounded_optional, read_regular_file_owner_nofollow_bounded_optional,
    wipe_and_remove_private_file, wipe_pen_pobox_doors_locked,
};

/// Upper bound when reading `hostd.json` to inspect its `group_id` field (1 MiB).
const MAX_HOSTD_CONFIG_BYTES: usize = 1024 * 1024;
/// Upper bound when reading an installed launchd plist or systemd unit (256 KiB).
const MAX_SERVICE_FILE_BYTES: usize = 256 * 1024;
/// Upper bound on recursive directory traversal entries when wiping pen/ACME directories.
const MAX_WIPE_ENTRIES: usize = 4096;
/// Protected files and directories directly inside `state_dir` that `hostd.json` must never wipe.
const PROTECTED_STORE_ENTRIES: &[&str] = &[
    "keys",
    "logs",
    "pens",
    "pending",
    "invites",
    "client_state.json",
    "config.json",
];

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

/// Normalizes `path` lexically by stripping `.` components, returning `None` if any `..`
/// (`Component::ParentDir`) component is present.
fn normalize_lexical_no_parent(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => continue,
            Component::ParentDir => return None,
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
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

fn canonical_or_normalized(path: &Path) -> PathBuf {
    std::fs::canonicalize(path)
        .unwrap_or_else(|_| normalize_lexical_no_parent(path).unwrap_or_else(|| path.to_path_buf()))
}

/// Returns `true` if `target` is inside `state_dir` and its first relative component matches
/// any entry in `PROTECTED_STORE_ENTRIES` ASCII case-insensitively (preventing `KEYS`,
/// `Client_State.json`, etc. bypasses on macOS/Windows and consistently on all platforms).
fn targets_protected_store_entry(state_dir: &Path, target: &Path) -> bool {
    let Ok(rel) = target.strip_prefix(state_dir) else {
        return false;
    };
    let Some(Component::Normal(first)) = rel.components().next() else {
        return false;
    };
    first.to_str().is_some_and(|s| {
        PROTECTED_STORE_ENTRIES
            .iter()
            .any(|entry| s.eq_ignore_ascii_case(entry))
    })
}

/// Returns `true` if `target` is root, equals `state_dir`, is an ancestor of `state_dir`,
/// or targets any protected store entry (ASCII case-insensitively) under `state_dir`.
fn hits_protected_store_boundary(state_dir: &Path, target: &Path) -> bool {
    target.parent().is_none()
        || target == Path::new("/")
        || target == state_dir
        || state_dir.starts_with(target)
        || targets_protected_store_entry(state_dir, target)
}

/// Validates a `hostd.json` child path (`host_secret_key_file` or `acme_storage_dir`) against
/// strict lexical containment, protected store paths, and symlink/reparse-point traversal.
///
/// Logs a warning and returns `None` if the path fails validation so callers never wipe
/// outside `cfg_parent` or `state_dir`.
fn resolve_safe_hostd_child_path(
    cfg_path: &Path,
    state_dir: &Path,
    rel_or_abs: &str,
    kind: &str,
) -> Option<PathBuf> {
    let trimmed = rel_or_abs.trim();
    if trimmed.is_empty() || rel_or_abs.contains('\0') {
        warn!(
            config = %cfg_path.display(),
            kind,
            "refusing empty or NUL-containing path in hostd config during pen wipe"
        );
        return None;
    }

    let raw = Path::new(trimmed);
    if raw.components().any(|c| matches!(c, Component::ParentDir)) {
        warn!(
            config = %cfg_path.display(),
            kind,
            value = %trimmed,
            "refusing parent-directory traversal ('..') in hostd config during pen wipe"
        );
        return None;
    }

    let Some(cfg_parent) = cfg_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    else {
        warn!(
            config = %cfg_path.display(),
            kind,
            "refusing hostd config path without parent directory during pen wipe"
        );
        return None;
    };

    let Some(cfg_parent_norm) = normalize_lexical_no_parent(cfg_parent) else {
        warn!(
            config = %cfg_path.display(),
            kind,
            "refusing hostd config parent containing '..' during pen wipe"
        );
        return None;
    };
    let Some(state_dir_norm) = normalize_lexical_no_parent(state_dir) else {
        warn!(
            config = %cfg_path.display(),
            kind,
            "refusing state_dir containing '..' during pen wipe"
        );
        return None;
    };

    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        cfg_parent_norm.join(raw)
    };
    let Some(candidate) = normalize_lexical_no_parent(&joined) else {
        warn!(
            config = %cfg_path.display(),
            kind,
            value = %trimmed,
            "refusing unnormalizable path in hostd config during pen wipe"
        );
        return None;
    };

    let state_dir_canon = std::fs::canonicalize(&state_dir_norm).ok();
    let cfg_parent_canon = std::fs::canonicalize(&cfg_parent_norm).ok();

    if candidate.parent().is_none()
        || candidate == Path::new("/")
        || candidate == cfg_parent_norm
        || cfg_parent_canon.as_ref().is_some_and(|c| candidate == *c)
        || candidate == state_dir_norm
        || state_dir_canon.as_ref().is_some_and(|c| candidate == *c)
    {
        warn!(
            config = %cfg_path.display(),
            kind,
            resolved = %candidate.display(),
            "refusing root, config parent, or state dir path in hostd config during pen wipe"
        );
        return None;
    }

    // Refuse wiping an ancestor of state_dir or any protected store path inside state_dir
    // (ASCII case-insensitive so `KEYS`, `Client_State.json`, etc. are always blocked).
    if hits_protected_store_boundary(&state_dir_norm, &candidate)
        || state_dir_canon
            .as_ref()
            .is_some_and(|sd_c| hits_protected_store_boundary(sd_c, &candidate))
    {
        warn!(
            config = %cfg_path.display(),
            kind,
            resolved = %candidate.display(),
            "refusing protected store path or ancestor of state_dir in hostd config during pen wipe"
        );
        return None;
    }

    // Require strict lexical containment inside either state_dir or cfg_parent (or their
    // canonicalized forms, e.g. macOS `/var/...` -> `/private/var/...` as written by
    // `init_hostd_config`).
    let containing_base = if candidate.starts_with(&state_dir_norm) {
        &state_dir_norm
    } else if let Some(ref sd_c) = state_dir_canon
        && candidate.starts_with(sd_c)
    {
        sd_c
    } else if candidate.starts_with(&cfg_parent_norm) {
        &cfg_parent_norm
    } else if let Some(ref cp_c) = cfg_parent_canon
        && candidate.starts_with(cp_c)
    {
        cp_c
    } else {
        warn!(
            config = %cfg_path.display(),
            kind,
            resolved = %candidate.display(),
            "refusing out-of-containment path in hostd config during pen wipe"
        );
        return None;
    };

    // Refuse symlinks/reparse points on every intermediate and target component below
    // containing_base, and confirm the deepest existing ancestor canonicalizes inside
    // canonicalized containing_base without hitting protected store entries.
    let rel_tail = candidate.strip_prefix(containing_base).ok()?;
    let mut cur = containing_base.clone();
    let mut last_existing = containing_base.clone();
    for comp in rel_tail.components() {
        cur.push(comp.as_os_str());
        match is_symlink_or_reparse_point(&cur) {
            Ok(Some(true)) => {
                warn!(
                    config = %cfg_path.display(),
                    kind,
                    path = %cur.display(),
                    "refusing symlink or reparse point in hostd config path during pen wipe"
                );
                return None;
            }
            Ok(Some(false)) => {
                last_existing = cur.clone();
            }
            Ok(None) => break,
            Err(err) => {
                warn!(
                    config = %cfg_path.display(),
                    kind,
                    path = %cur.display(),
                    %err,
                    "failed inspecting hostd config path component during pen wipe"
                );
                return None;
            }
        }
    }

    if let Ok(base_canon) = std::fs::canonicalize(containing_base) {
        let Ok(ancestor_canon) = std::fs::canonicalize(&last_existing) else {
            warn!(
                config = %cfg_path.display(),
                kind,
                path = %last_existing.display(),
                "refusing uncanonicalizable ancestor in hostd config path during pen wipe"
            );
            return None;
        };
        if !ancestor_canon.starts_with(&base_canon) {
            warn!(
                config = %cfg_path.display(),
                kind,
                ancestor = %ancestor_canon.display(),
                base = %base_canon.display(),
                "refusing hostd config path escaping base directory via canonicalization"
            );
            return None;
        }
        let non_existing_tail = candidate.strip_prefix(&last_existing).ok()?;
        let canon_candidate = if non_existing_tail.as_os_str().is_empty() {
            ancestor_canon.clone()
        } else {
            ancestor_canon.join(non_existing_tail)
        };
        if cfg_parent_canon
            .as_ref()
            .is_some_and(|cp_c| canon_candidate == *cp_c)
        {
            warn!(
                config = %cfg_path.display(),
                kind,
                resolved = %canon_candidate.display(),
                "refusing canonicalized config parent path in hostd config during pen wipe"
            );
            return None;
        }
        if let Some(ref sd_c) = state_dir_canon {
            if hits_protected_store_boundary(sd_c, &canon_candidate)
                || hits_protected_store_boundary(sd_c, &ancestor_canon) && ancestor_canon != *sd_c
            {
                warn!(
                    config = %cfg_path.display(),
                    kind,
                    resolved = %canon_candidate.display(),
                    "refusing canonicalized protected store path in hostd config during pen wipe"
                );
                return None;
            }
            for entry in PROTECTED_STORE_ENTRIES {
                if let Ok(prot_c) = std::fs::canonicalize(sd_c.join(entry))
                    && (canon_candidate == prot_c
                        || canon_candidate.starts_with(&prot_c)
                        || prot_c.starts_with(&canon_candidate))
                {
                    warn!(
                        config = %cfg_path.display(),
                        kind,
                        resolved = %canon_candidate.display(),
                        "refusing canonicalized protected store entry in hostd config during pen wipe"
                    );
                    return None;
                }
            }
        }
    }

    Some(candidate)
}

fn is_protected_store_path(state_dir: &Path, path: &Path) -> bool {
    let Some(state_dir_norm) = normalize_lexical_no_parent(state_dir) else {
        return false;
    };
    let Some(path_norm) = normalize_lexical_no_parent(path) else {
        return true;
    };
    if hits_protected_store_boundary(&state_dir_norm, &path_norm) {
        return true;
    }
    if let Ok(state_dir_canon) = std::fs::canonicalize(&state_dir_norm) {
        if hits_protected_store_boundary(&state_dir_canon, &path_norm) {
            return true;
        }
        if let Ok(path_canon) = std::fs::canonicalize(&path_norm) {
            if hits_protected_store_boundary(&state_dir_canon, &path_canon) {
                return true;
            }
            for entry in PROTECTED_STORE_ENTRIES {
                if let Ok(prot_c) = std::fs::canonicalize(state_dir_canon.join(entry))
                    && (path_canon == prot_c
                        || path_canon.starts_with(&prot_c)
                        || prot_c.starts_with(&path_canon))
                {
                    return true;
                }
            }
        }
    }
    false
}

fn path_overlaps_protected(
    target: &Path,
    protected_paths: &BTreeSet<PathBuf>,
    is_dir: bool,
) -> bool {
    let target_norm = normalize_lexical_no_parent(target).unwrap_or_else(|| target.to_path_buf());
    let target_canon = std::fs::canonicalize(&target_norm).ok();

    if protected_paths.contains(&target_norm) {
        return true;
    }
    if let Some(ref tc) = target_canon
        && protected_paths.contains(tc)
    {
        return true;
    }
    for p in protected_paths {
        if is_dir && p.starts_with(&target_norm) || target_norm.starts_with(p) {
            return true;
        }
        if let Some(ref tc) = target_canon
            && (is_dir && p.starts_with(tc) || tc.starts_with(p))
        {
            return true;
        }
    }
    false
}

fn insert_path_variants(set: &mut BTreeSet<PathBuf>, path: &Path) {
    if let Some(norm) = normalize_lexical_no_parent(path) {
        if let Ok(canon) = std::fs::canonicalize(&norm) {
            set.insert(canon);
        }
        set.insert(norm);
    } else {
        if let Ok(canon) = std::fs::canonicalize(path) {
            set.insert(canon);
        }
        set.insert(path.to_path_buf());
    }
}

/// Collects hostd config, key, and ACME paths referenced by any other remaining pen so leaving
/// one pen can never wipe shared or primary-pen hostd material.
fn collect_other_pens_hostd_paths(
    remaining_pens: &BTreeMap<GroupId, PenClientRecord>,
    state_dir: &Path,
) -> BTreeSet<PathBuf> {
    let mut protected = BTreeSet::new();
    let default_hostd_cfg = state_dir.join("hostd.json");
    if remaining_pens.is_empty() {
        return protected;
    }

    let mut other_cfgs: Vec<(PathBuf, Option<String>)> = Vec::new();
    let mut seen_cfgs: BTreeSet<PathBuf> = BTreeSet::new();
    for pen in remaining_pens.values() {
        if let Some(ref custom) = pen.hostd_config_path {
            insert_path_variants(&mut protected, custom);
            let key = canonical_or_normalized(custom);
            if seen_cfgs.insert(key) {
                other_cfgs.push((custom.clone(), None));
            }
        }
    }
    // Check default hostd.json against every remaining pen's group_id.
    if let Ok(Some(bytes)) = read_regular_file_owner_nofollow_bounded_optional(
        &default_hostd_cfg,
        MAX_HOSTD_CONFIG_BYTES,
    ) && let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&bytes)
        && let Some(cfg_gid) = parsed.get("group_id").and_then(|v| v.as_str())
        && remaining_pens
            .values()
            .any(|p| cfg_gid.eq_ignore_ascii_case(&p.group_id.to_hex()))
    {
        insert_path_variants(&mut protected, &default_hostd_cfg);
        let key = canonical_or_normalized(&default_hostd_cfg);
        if seen_cfgs.insert(key) {
            other_cfgs.push((default_hostd_cfg, Some(cfg_gid.to_owned())));
        }
    }

    for (cfg_path, _) in other_cfgs {
        let Ok(Some(bytes)) =
            read_regular_file_owner_nofollow_bounded_optional(&cfg_path, MAX_HOSTD_CONFIG_BYTES)
        else {
            continue;
        };
        let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            continue;
        };
        let key_rel = parsed
            .get("host_secret_key_file")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("hostd.key");
        if let Some(kp) =
            resolve_safe_hostd_child_path(&cfg_path, state_dir, key_rel, "host_secret_key_file")
        {
            insert_path_variants(&mut protected, &kp);
        }
        let acme_rel = parsed
            .get("acme_storage_dir")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("acme");
        if let Some(ap) =
            resolve_safe_hostd_child_path(&cfg_path, state_dir, acme_rel, "acme_storage_dir")
        {
            insert_path_variants(&mut protected, &ap);
        }
    }

    protected
}

fn text_references_path_token(text: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let mut start = 0;
    while let Some(rel_idx) = text[start..].find(needle) {
        let idx = start + rel_idx;
        let end = idx + needle.len();
        let prev_ok = text[..idx]
            .chars()
            .next_back()
            .is_none_or(|c| matches!(c, ' ' | '\t' | '\r' | '\n' | '=' | '"' | '\'' | '>'));
        let next_ok = text[end..]
            .chars()
            .next()
            .is_none_or(|c| matches!(c, ' ' | '\t' | '\r' | '\n' | '"' | '\'' | '<'));
        if prev_ok && next_ok {
            return true;
        }
        start = idx + needle.len();
    }
    false
}

fn installed_hostd_service_references_config(
    state_dir: &Path,
    cfg_path: &Path,
    default_hostd_cfg: &Path,
) -> bool {
    let env = ServiceEnv::from_system(state_dir.to_path_buf());
    let service_file = match env.platform {
        ServicePlatform::Launchd => {
            crate::service::launchd::plist_path(&env, ServiceKind::Hostd).ok()
        }
        ServicePlatform::Systemd => {
            crate::service::systemd::unit_path(&env, ServiceKind::Hostd).ok()
        }
        ServicePlatform::Windows => {
            return canonical_or_normalized(cfg_path) == canonical_or_normalized(default_hostd_cfg);
        }
    };
    let Some(service_file) = service_file else {
        return false;
    };
    let Ok(Some(bytes)) =
        read_regular_file_nofollow_bounded_optional(&service_file, MAX_SERVICE_FILE_BYTES)
    else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return false;
    };

    let mut needles = vec![cfg_path.to_string_lossy().into_owned()];
    if let Ok(canon) = std::fs::canonicalize(cfg_path) {
        let s = canon.to_string_lossy().into_owned();
        if !needles.contains(&s) {
            needles.push(s);
        }
    }
    needles.iter().any(|n| {
        if text_references_path_token(text, n) {
            return true;
        }
        match env.platform {
            ServicePlatform::Launchd => crate::service::launchd::xml_escape_plist_string("cfg", n)
                .is_ok_and(|esc| text_references_path_token(text, &esc)),
            ServicePlatform::Systemd => {
                crate::service::systemd::escape_systemd_arg("cfg", n)
                    .is_ok_and(|esc| text_references_path_token(text, &esc))
                    || text_references_path_token(text, &n.replace('%', "%%"))
            }
            ServicePlatform::Windows => false,
        }
    })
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

#[allow(clippy::too_many_arguments)]
fn wipe_matching_hostd_config(
    cfg_path: &Path,
    default_hostd_cfg: &Path,
    gid_hex: &str,
    state_dir: &Path,
    other_pen_paths: &BTreeSet<PathBuf>,
    allow_service_uninstall: bool,
    should_uninstall_hostd_service: &mut bool,
    post_uninstall_key_paths: &mut Vec<PathBuf>,
    post_uninstall_acme_paths: &mut Vec<PathBuf>,
) -> bool {
    if is_protected_store_path(state_dir, cfg_path) {
        warn!(
            path = %cfg_path.display(),
            "refusing protected store path as hostd config during pen wipe"
        );
        return false;
    }
    let bytes =
        match read_regular_file_owner_nofollow_bounded_optional(cfg_path, MAX_HOSTD_CONFIG_BYTES) {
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

    if path_overlaps_protected(cfg_path, other_pen_paths, false) {
        warn!(
            path = %cfg_path.display(),
            "refusing to wipe hostd config referenced by another remaining pen"
        );
        return false;
    }

    // Check installed service file BEFORE deleting cfg_path; actual launchctl/systemctl/schtasks
    // uninstall runs AFTER releasing `.state.lock`.
    if allow_service_uninstall
        && !*should_uninstall_hostd_service
        && installed_hostd_service_references_config(state_dir, cfg_path, default_hostd_cfg)
    {
        *should_uninstall_hostd_service = true;
    }

    let key_rel = parsed
        .get("host_secret_key_file")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("hostd.key");
    if let Some(key_path) =
        resolve_safe_hostd_child_path(cfg_path, state_dir, key_rel, "host_secret_key_file")
    {
        if path_overlaps_protected(&key_path, other_pen_paths, false) {
            warn!(
                path = %key_path.display(),
                "skipping hostd key wipe because another remaining pen references the same path"
            );
        } else {
            wipe_file_best_effort(&key_path);
            post_uninstall_key_paths.push(key_path);
        }
    }

    let acme_rel = parsed
        .get("acme_storage_dir")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("acme");
    if let Some(acme_path) =
        resolve_safe_hostd_child_path(cfg_path, state_dir, acme_rel, "acme_storage_dir")
    {
        if path_overlaps_protected(&acme_path, other_pen_paths, true) {
            warn!(
                path = %acme_path.display(),
                "skipping acme dir wipe because another remaining pen references a path inside it"
            );
        } else {
            let mut budget = MAX_WIPE_ENTRIES;
            if wipe_dir_regular_files_and_remove(&acme_path, &mut budget) {
                warn!(
                    path = %acme_path.display(),
                    max_entries = MAX_WIPE_ENTRIES,
                    "ACME directory wipe stopped at entry budget; inspect and remove remaining files manually"
                );
            }
            post_uninstall_acme_paths.push(acme_path);
        }
    }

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

    // 1. Remove `gid` from `client_state.json` FIRST and wipe all hostd/log/pending/invite/
    //    keychain artifacts (and master seed if 0 pens remain) while holding exclusive
    //    `.state.lock` so no concurrent writer can observe the pen and re-create wiped state.
    let (
        _,
        remaining_pens,
        (
            hostd_wiped,
            should_uninstall_hostd_service,
            post_uninstall_key_paths,
            post_uninstall_acme_paths,
            master_seed_wiped,
            first_keychain_err,
        ),
    ) = store.remove_pen_and_run_locked(&gid, |remaining_pens, removed_rec, root_dir| {
        let mut hostd_wiped = false;
        let mut should_uninstall_hostd_service = false;
        let mut post_uninstall_key_paths = Vec::new();
        let mut post_uninstall_acme_paths = Vec::new();
        let default_hostd_cfg = root_dir.join("hostd.json");
        let other_pen_paths = collect_other_pens_hostd_paths(remaining_pens, root_dir);
        let mut candidate_configs = vec![default_hostd_cfg.clone()];
        let mut seen_configs = BTreeSet::from([canonical_or_normalized(&default_hostd_cfg)]);
        if let Some(ref custom_cfg) = rec.hostd_config_path
            && seen_configs.insert(canonical_or_normalized(custom_cfg))
        {
            candidate_configs.push(custom_cfg.clone());
        }
        if let Some(custom_cfg) = removed_rec.and_then(|r| r.hostd_config_path.as_ref())
            && seen_configs.insert(canonical_or_normalized(custom_cfg))
        {
            candidate_configs.push(custom_cfg.clone());
        }
        for cfg_path in candidate_configs {
            if wipe_matching_hostd_config(
                &cfg_path,
                &default_hostd_cfg,
                &gid_hex,
                root_dir,
                &other_pen_paths,
                allow_service_uninstall,
                &mut should_uninstall_hostd_service,
                &mut post_uninstall_key_paths,
                &mut post_uninstall_acme_paths,
            ) {
                hostd_wiped = true;
            }
        }

        let mut first_keychain_err: Option<anyhow::Error> = None;

        // Explicitly zero-wipe wakes.json BEFORE `wipe_dir_regular_files_and_remove`'s
        // 4096-entry directory traversal budget so a crowded `pens/<gid>/` directory can
        // never starve webhook credential erasure.
        if let Err(err) = crate::state::wipe_pen_wakes_file_locked(root_dir, &gid) {
            warn!(
                group_id = %gid_hex,
                %err,
                "failed wiping pen wakes.json during local pen wipe"
            );
            first_keychain_err = Some(err.into());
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

        // Securely wipe <state_dir>/logs/<gid_hex>.json and its optional .pin.json sidecar.
        let log_path = root_dir.join("logs").join(format!("{gid_hex}.json"));
        wipe_file_best_effort(&log_path);
        let pin_path = root_dir
            .join("logs")
            .join(format!("{gid_hex}.json.pin.json"));
        wipe_file_best_effort(&pin_path);

        // Securely wipe <state_dir>/pending/<gid_hex>-seq*.json.
        wipe_pending_ops_for_pen(root_dir, &gid_hex);

        // Delete all pending invites for gid (without re-acquiring `.state.lock`).
        wipe_pending_invites_for_pen(root_dir, &gid, &gid_hex);

        // Delete ALL active, pending, and sealed owner key artifacts plus hot per-pen slots
        // (attempt every artifact even if one fails).
        if let Err(err) = keychain.delete_all_owner_keys_for_pen(gid)
            && first_keychain_err.is_none()
        {
            first_keychain_err = Some(err.into());
        }
        let per_pen_hot_slots = [
            crate::state::HotKeySlot::DeviceHybridKem(gid),
            crate::state::HotKeySlot::PenGmk(gid),
        ];
        for slot in &per_pen_hot_slots {
            if let Err(err) = keychain.delete_hot_secret(slot)
                && first_keychain_err.is_none()
            {
                first_keychain_err = Some(err.into());
            }
        }
        if let Some(err) = wipe_pen_pobox_doors_locked(root_dir, keychain, &gid_hex)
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
            match keychain.delete_secret(&KeychainSlot::device_transport_master_seed()) {
                Ok(()) => master_seed_wiped = true,
                Err(err) if first_keychain_err.is_none() => {
                    first_keychain_err = Some(err.into());
                }
                Err(_) => {}
            }
        }

        Ok((
            hostd_wiped,
            should_uninstall_hostd_service,
            post_uninstall_key_paths,
            post_uninstall_acme_paths,
            master_seed_wiped,
            first_keychain_err,
        ))
    })?;

    // 2. Run OS service-manager subprocesses (`launchctl`/`systemctl`/`schtasks`) AFTER
    //    releasing `.state.lock`, then re-wipe the already-validated hostd key and ACME paths
    //    so an in-flight ACME save cannot leave an orphaned TLS private key behind (`SF-1`).
    let mut hostd_service_uninstalled = false;
    if allow_service_uninstall && should_uninstall_hostd_service {
        hostd_service_uninstalled =
            try_uninstall_service_best_effort(&state_dir, ServiceKind::Hostd);
        for key_path in &post_uninstall_key_paths {
            wipe_file_best_effort(key_path);
        }
        for acme_path in &post_uninstall_acme_paths {
            let mut budget = MAX_WIPE_ENTRIES;
            if wipe_dir_regular_files_and_remove(acme_path, &mut budget) {
                warn!(
                    path = %acme_path.display(),
                    max_entries = MAX_WIPE_ENTRIES,
                    "post-uninstall ACME directory wipe stopped at entry budget; inspect and remove remaining files manually"
                );
            }
        }
    }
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
        hostd_wiped,
        hostd_service_uninstalled,
        daemon_service_uninstalled,
        master_seed_wiped,
        remaining_pens,
    })
}
