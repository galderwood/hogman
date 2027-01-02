//! Shared pen target parsing and Layer-0-verified device/handle/machine-name resolution.

use anyhow::bail;
use serde::{Deserialize, Serialize};

use hogman_client_core::sanitize_cli_display;
use hogman_dag::names::validate_pen_slug;
use hogman_dag::{
    AuthorityState, DirectorySnapshot, Ed25519PublicKey, format_device_name_for_render,
    normalize_member_handle, sanitize_device_name_for_render,
};

use super::membership::format_device_fingerprint;
use super::resolve_pen;
use super::server::{device_name_matches_query, format_short_device_fingerprint};
use crate::state::{ClientStore, PenClientRecord, PenLifecycleStatus};

/// Parsed `<pen>` CLI/operation target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PenTarget {
    pub pen_slug: String,
}

impl PenTarget {
    /// Formats back to `<pen>`.
    pub fn display_target(&self) -> String {
        self.pen_slug.clone()
    }
}

/// Strictly parses a `<pen>` target string.
///
/// Rejects whitespace, `/` separators, and validates `pen_slug` via [`validate_pen_slug`].
pub fn parse_pen_target(raw: &str) -> anyhow::Result<PenTarget> {
    if raw.is_empty() || raw != raw.trim() {
        bail!("invalid pen target {raw:?}: must be non-empty without surrounding whitespace");
    }
    if raw.contains('/') {
        bail!("invalid pen target {raw:?}: '/' is not allowed (expected <pen>)");
    }
    validate_pen_slug(raw)?;
    Ok(PenTarget {
        pen_slug: raw.to_owned(),
    })
}

/// Filtering options for [`resolve_target_devices`].
#[derive(Debug, Clone, Copy, Default)]
pub struct ResolveDeviceOpts {
    /// When `true`, restrict matches strictly to active servers (`state.is_host_active`).
    pub require_host: bool,
    /// Optional device pubkey to exclude from handle/name matches (used by handle-based `kick`
    /// to exclude the owner's own device unless named explicitly by 64-hex pubkey per `#4416`).
    pub exclude_device: Option<Ed25519PublicKey>,
}

/// Layer-0-verified device candidate enriched with decrypted Layer-1 directory metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedDeviceCandidate {
    pub device_pubkey: Ed25519PublicKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    pub is_host: bool,
    pub fingerprint: String,
}

impl ResolvedDeviceCandidate {
    /// Human-readable role label (`SERVER` or `PERSONAL DEVICE`).
    pub const fn role_label(&self) -> &'static str {
        if self.is_host {
            "SERVER"
        } else {
            "PERSONAL DEVICE"
        }
    }
}

/// Resolution result returned by [`resolve_target_devices`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedDeviceMatch {
    /// Matched explicitly by 64-hex `Ed25519PublicKey` (bypasses `exclude_device`).
    ExactPubkey(ResolvedDeviceCandidate),
    /// Matched by exact normalized member handle (one or more Layer-0-active devices).
    Handle {
        handle: String,
        devices: Vec<ResolvedDeviceCandidate>,
    },
    /// Matched uniquely (case-insensitively) by machine `device_name` across eligible candidates.
    UniqueDeviceName(ResolvedDeviceCandidate),
    /// Matched `> 1` candidates case-insensitively by machine `device_name` (`#4429`).
    Ambiguous(Vec<ResolvedDeviceCandidate>),
}

impl ResolvedDeviceMatch {
    /// Flattens unambiguous matches into candidate slice; returns `Err` on `Ambiguous`.
    pub fn into_unambiguous_devices(
        self,
        query: &str,
    ) -> anyhow::Result<Vec<ResolvedDeviceCandidate>> {
        match self {
            Self::ExactPubkey(c) | Self::UniqueDeviceName(c) => Ok(vec![c]),
            Self::Handle { devices, .. } => Ok(devices),
            Self::Ambiguous(cands) => {
                let summary: Vec<String> = cands
                    .iter()
                    .map(|c| {
                        format!(
                            "{} ({}, {}, {})",
                            c.handle.as_deref().unwrap_or("unknown"),
                            c.device_name.as_deref().unwrap_or("unknown"),
                            c.role_label(),
                            c.fingerprint
                        )
                    })
                    .collect();
                bail!(
                    "device selector '{query}' is ambiguous ({} matching devices: {}); specify handle or exact 64-hex pubkey",
                    cands.len(),
                    summary.join("; ")
                );
            }
        }
    }
}

fn build_candidate(
    state: &AuthorityState,
    dir: &DirectorySnapshot,
    pk: Ed25519PublicKey,
) -> Option<ResolvedDeviceCandidate> {
    let dev_rec = state.active_devices().get(&pk)?;
    let profile = dir.members.get(&pk);
    Some(ResolvedDeviceCandidate {
        device_pubkey: pk,
        handle: profile.map(|p| p.handle.clone()),
        device_name: profile.map(|p| p.device_name.clone()),
        is_host: dev_rec.is_host && state.is_host_active(&pk),
        fingerprint: format_device_fingerprint(&pk),
    })
}

/// Resolves a user-supplied target (`<64-hex pubkey>` | `<handle>` | `<machine-name>`) strictly
/// against Layer-0 verified `state.active_devices()`, cross-checked with `DirectorySnapshot`
/// (`#4416`, `#4424`, `#4429`, `#4434`).
///
/// Precedence:
/// 1. Exact 64-hex `Ed25519PublicKey` (validates active in Layer-0 and `is_host_active` if
///    `require_host`; bypasses `exclude_device` because the user named the exact device).
/// 2. Exact normalized handle match in `dir.members` (all Layer-0-active devices under that
///    handle after applying `require_host` and `exclude_device`).
/// 3. Unique case-insensitive `device_name` match across eligible active candidates (returns
///    [`ResolvedDeviceMatch::Ambiguous`] if `> 1` match).
fn parse_exact_64_hex_pubkey(trimmed: &str) -> anyhow::Result<Option<Ed25519PublicKey>> {
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let pk = Ed25519PublicKey::from_hex(&trimmed.to_ascii_lowercase())?;
        pk.validate()?;
        Ok(Some(pk))
    } else {
        Ok(None)
    }
}

fn candidate_matches_handle(c: &ResolvedDeviceCandidate, norm_q: &str) -> bool {
    c.handle
        .as_deref()
        .and_then(|h| normalize_member_handle(h).ok())
        .is_some_and(|h| h == norm_q)
}

fn collect_sorted_active_candidates(
    state: &AuthorityState,
    dir: &DirectorySnapshot,
) -> Vec<ResolvedDeviceCandidate> {
    let mut all_active: Vec<ResolvedDeviceCandidate> = state
        .active_devices()
        .keys()
        .copied()
        .filter_map(|pk| build_candidate(state, dir, pk))
        .collect();
    all_active.sort_by_key(|a| a.device_pubkey);
    all_active
}

pub fn resolve_target_devices(
    state: &AuthorityState,
    dir: &DirectorySnapshot,
    query: &str,
    opts: ResolveDeviceOpts,
) -> anyhow::Result<ResolvedDeviceMatch> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        bail!("device/handle selector must not be empty");
    }

    if let Some(pk) = parse_exact_64_hex_pubkey(trimmed)? {
        if !state.active_devices().contains_key(&pk) {
            bail!("device {} is not an active device in this pen", pk.to_hex());
        }
        if opts.require_host && !state.is_host_active(&pk) {
            bail!(
                "device {} is not an active server (is_host=true) in this pen",
                pk.to_hex()
            );
        }
        let cand = build_candidate(state, dir, pk).expect("active device present");
        return Ok(ResolvedDeviceMatch::ExactPubkey(cand));
    }

    let all_active = collect_sorted_active_candidates(state, dir);
    let eligible: Vec<ResolvedDeviceCandidate> = all_active
        .iter()
        .filter(|c| !opts.require_host || c.is_host)
        .filter(|c| opts.exclude_device != Some(c.device_pubkey))
        .cloned()
        .collect();

    if let Ok(norm_q) = normalize_member_handle(trimmed) {
        let matching_all: Vec<&ResolvedDeviceCandidate> = all_active
            .iter()
            .filter(|c| candidate_matches_handle(c, &norm_q))
            .collect();
        if !matching_all.is_empty() {
            let mut matching_eligible: Vec<ResolvedDeviceCandidate> = eligible
                .iter()
                .filter(|c| candidate_matches_handle(c, &norm_q))
                .cloned()
                .collect();
            if !matching_eligible.is_empty() {
                matching_eligible.sort_by_key(|a| a.device_pubkey);
                return Ok(ResolvedDeviceMatch::Handle {
                    handle: norm_q,
                    devices: matching_eligible,
                });
            }
            if opts.require_host && !matching_all.iter().any(|c| c.is_host) {
                bail!("handle '{norm_q}' has no active server (is_host=true) devices in this pen");
            }
            if let Some(excl) = opts.exclude_device
                && matching_all.iter().all(|c| c.device_pubkey == excl)
            {
                bail!(
                    "handle '{norm_q}' only matches your own device ({}); pass the explicit 64-hex device pubkey to target it",
                    format_device_fingerprint(&excl)
                );
            }
        }
    }

    // 3. Unique case-insensitive `device_name` match across eligible active candidates.
    let mut name_matches: Vec<ResolvedDeviceCandidate> = eligible
        .into_iter()
        .filter(|c| {
            c.device_name
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(trimmed))
        })
        .collect();
    match name_matches.len() {
        1 => Ok(ResolvedDeviceMatch::UniqueDeviceName(
            name_matches.remove(0),
        )),
        n if n > 1 => {
            name_matches.sort_by_key(|a| a.device_pubkey);
            Ok(ResolvedDeviceMatch::Ambiguous(name_matches))
        }
        _ => {
            // Provide a clear diagnostic if the name matched only a non-host or excluded self device.
            let raw_name_matches: Vec<&ResolvedDeviceCandidate> = all_active
                .iter()
                .filter(|c| {
                    c.device_name
                        .as_deref()
                        .is_some_and(|n| n.eq_ignore_ascii_case(trimmed))
                })
                .collect();
            if !raw_name_matches.is_empty() {
                if opts.require_host && !raw_name_matches.iter().any(|c| c.is_host) {
                    bail!("device '{trimmed}' is not an active server (is_host=true) in this pen");
                }
                if let Some(excl) = opts.exclude_device
                    && raw_name_matches.iter().all(|c| c.device_pubkey == excl)
                {
                    bail!(
                        "device '{trimmed}' matches your own device ({}); pass the explicit 64-hex device pubkey to target it",
                        format_device_fingerprint(&excl)
                    );
                }
            }
            bail!(
                "no active {} matching '{trimmed}' found in pen directory",
                if opts.require_host {
                    "server"
                } else {
                    "device"
                }
            );
        }
    }
}

/// Resolves `query` strictly to a single active device (failing closed on multi-device handles
/// or ambiguous machine names).
pub fn resolve_single_device(
    state: &AuthorityState,
    dir: &DirectorySnapshot,
    query: &str,
    opts: ResolveDeviceOpts,
) -> anyhow::Result<ResolvedDeviceCandidate> {
    let mut devices =
        resolve_target_devices(state, dir, query, opts)?.into_unambiguous_devices(query)?;
    match devices.len() {
        1 => Ok(devices.remove(0)),
        n => {
            let summary: Vec<String> = devices
                .iter()
                .map(|c| {
                    format!(
                        "{} ({}, {})",
                        c.device_name.as_deref().unwrap_or("unknown"),
                        c.role_label(),
                        c.fingerprint
                    )
                })
                .collect();
            bail!(
                "selector '{query}' matched {n} devices ({}); specify a unique machine name or exact 64-hex pubkey",
                summary.join("; ")
            );
        }
    }
}

/// Returns all Layer-0-active `(device_pubkey, is_host)` pairs currently assigned normalized
/// `norm_handle` in `dir`.
pub fn active_devices_for_handle(
    state: &AuthorityState,
    dir: &DirectorySnapshot,
    norm_handle: &str,
) -> Vec<(Ed25519PublicKey, bool)> {
    let mut out = Vec::new();
    for (pk, profile) in &dir.members {
        let Some(dev_rec) = state.active_devices().get(pk) else {
            continue;
        };
        if normalize_member_handle(&profile.handle).ok().as_deref() == Some(norm_handle) {
            out.push((*pk, dev_rec.is_host && state.is_host_active(pk)));
        }
    }
    out.sort_by_key(|(pk, _)| *pk);
    out
}

/// Lists all Layer-0-verified active devices in `state`, enriched with `DirectorySnapshot`
/// profiles and sorted deterministically by `(handle, device_name, device_pubkey)`.
pub fn list_active_device_candidates(
    state: &AuthorityState,
    dir: &DirectorySnapshot,
) -> Vec<ResolvedDeviceCandidate> {
    let mut out: Vec<ResolvedDeviceCandidate> = state
        .active_devices()
        .keys()
        .copied()
        .filter_map(|pk| build_candidate(state, dir, pk))
        .collect();
    out.sort_by(|a, b| {
        a.handle
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase()
            .cmp(&b.handle.as_deref().unwrap_or("").to_ascii_lowercase())
            .then_with(|| {
                a.device_name
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .cmp(&b.device_name.as_deref().unwrap_or("").to_ascii_lowercase())
            })
            .then_with(|| a.device_pubkey.cmp(&b.device_pubkey))
    });
    out
}

fn format_candidate_list(cands: &[ResolvedDeviceCandidate]) -> String {
    cands
        .iter()
        .map(|c| {
            format!(
                "{} ({}, {}, {})",
                c.handle.as_deref().unwrap_or("unknown"),
                c.device_name.as_deref().unwrap_or("unknown"),
                c.role_label(),
                c.fingerprint
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Resolves `--device <device-name|handle|hex-prefix|64-hex-pubkey>` strictly to one verified
/// active Layer-0 server (`state.is_host_active`), failing closed with a clear message on
/// ambiguity, non-host devices, or revoked/unknown devices.
pub fn resolve_host_device_selector(
    state: &AuthorityState,
    dir: &DirectorySnapshot,
    query: &str,
) -> anyhow::Result<ResolvedDeviceCandidate> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        bail!("device selector must not be empty");
    }

    if let Some(pk) = parse_exact_64_hex_pubkey(trimmed)? {
        if state.revoked_pubkeys().contains(&pk) {
            bail!(
                "device {} has been revoked in this pen; target must be an active server (is_host=true)",
                pk.to_hex()
            );
        }
        if !state.active_devices().contains_key(&pk) {
            bail!("device {} is not an active device in this pen", pk.to_hex());
        }
        if !state.is_host_active(&pk) {
            bail!(
                "device {} is not an active server (is_host=true) in this pen",
                pk.to_hex()
            );
        }
        return Ok(build_candidate(state, dir, pk).expect("active host device present"));
    }

    let all_active = collect_sorted_active_candidates(state, dir);
    let active_hosts: Vec<ResolvedDeviceCandidate> =
        all_active.iter().filter(|c| c.is_host).cloned().collect();

    if let Ok(norm_q) = normalize_member_handle(trimmed)
        && all_active.iter().any(|c| candidate_matches_handle(c, &norm_q))
    {
        let mut host_matches: Vec<ResolvedDeviceCandidate> = active_hosts
            .iter()
            .filter(|c| candidate_matches_handle(c, &norm_q))
            .cloned()
            .collect();
        match host_matches.len() {
            1 => return Ok(host_matches.remove(0)),
            0 => bail!("handle '{norm_q}' has no active server (is_host=true) devices in this pen"),
            n => bail!(
                "handle '{norm_q}' is ambiguous ({n} active servers: {}); specify a unique device name or pubkey",
                format_candidate_list(&host_matches)
            ),
        }
    }

    // 3. Exact case-insensitive `device_name` match across active hosts.
    let mut name_host_matches: Vec<ResolvedDeviceCandidate> = active_hosts
        .iter()
        .filter(|c| {
            c.device_name
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(trimmed))
        })
        .cloned()
        .collect();
    match name_host_matches.len() {
        1 => return Ok(name_host_matches.remove(0)),
        n if n > 1 => {
            bail!(
                "device name '{trimmed}' is ambiguous ({n} active servers: {}); specify a unique pubkey prefix or full 64-hex pubkey",
                format_candidate_list(&name_host_matches)
            );
        }
        _ => {}
    }

    let non_host_name_matches: Vec<ResolvedDeviceCandidate> = all_active
        .iter()
        .filter(|c| {
            !c.is_host
                && c.device_name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(trimmed))
        })
        .cloned()
        .collect();
    if !non_host_name_matches.is_empty() {
        bail!(
            "device '{trimmed}' is not an active server (is_host=true) in this pen ({})",
            format_candidate_list(&non_host_name_matches)
        );
    }

    // 4. Short/hex pubkey prefix or dash-separated fingerprint prefix (4..64 hex chars).
    if !trimmed.starts_with('-')
        && !trimmed.ends_with('-')
        && !trimmed.contains("--")
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
    {
        let hex_prefix: String = trimmed
            .chars()
            .filter(|&c| c != '-')
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if hex_prefix.len() >= 4 && hex_prefix.len() < 64 {
            let mut prefix_host_matches: Vec<ResolvedDeviceCandidate> = active_hosts
                .iter()
                .filter(|c| c.device_pubkey.to_hex().starts_with(&hex_prefix))
                .cloned()
                .collect();
            match prefix_host_matches.len() {
                1 => return Ok(prefix_host_matches.remove(0)),
                n if n > 1 => {
                    bail!(
                        "device pubkey prefix '{trimmed}' is ambiguous ({n} active servers: {}); specify a longer prefix or full 64-hex pubkey",
                        format_candidate_list(&prefix_host_matches)
                    );
                }
                _ => {
                    let non_host_prefix_matches: Vec<ResolvedDeviceCandidate> = all_active
                        .iter()
                        .filter(|c| !c.is_host && c.device_pubkey.to_hex().starts_with(&hex_prefix))
                        .cloned()
                        .collect();
                    if !non_host_prefix_matches.is_empty() {
                        bail!(
                            "device pubkey prefix '{trimmed}' matches non-server device(s) ({}); target must be an active server (is_host=true)",
                            format_candidate_list(&non_host_prefix_matches)
                        );
                    }
                    if state
                        .revoked_pubkeys()
                        .iter()
                        .any(|pk| pk.to_hex().starts_with(&hex_prefix))
                    {
                        bail!(
                            "device pubkey prefix '{trimmed}' matches a revoked device; target must be an active server (is_host=true)"
                        );
                    }
                }
            }
        }
    }

    // Surface an explicit revoked diagnostic if stale directory metadata still references it.
    let revoked_dir_match = dir.members.iter().any(|(pk, profile)| {
        state.revoked_pubkeys().contains(pk)
            && (profile.device_name.eq_ignore_ascii_case(trimmed)
                || normalize_member_handle(trimmed)
                    .ok()
                    .zip(normalize_member_handle(&profile.handle).ok())
                    .is_some_and(|(a, b)| a == b))
    });
    if revoked_dir_match {
        bail!(
            "device '{trimmed}' matches a revoked device; target must be an active server (is_host=true)"
        );
    }

    bail!("no active server (is_host=true) matching '{trimmed}' found in pen directory")
}

/// Verified Layer-0 peer resolved from either a 64-hex `peer_id` or an unambiguous
/// `@handle/device` selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPenPeer {
    pub peer_id: Ed25519PublicKey,
    pub handle: Option<String>,
    pub device_name: Option<String>,
    pub is_host: bool,
    pub short_fingerprint: String,
}

impl ResolvedPenPeer {
    /// Human-readable label for startup audit output on stderr.
    pub fn display_label(&self) -> String {
        let hex = self.peer_id.to_hex();
        match (&self.handle, &self.device_name) {
            (Some(h), Some(d)) => format!(
                "{hex} (@{}/{} [{}])",
                sanitize_cli_display(h),
                sanitize_cli_display(d),
                self.short_fingerprint
            ),
            _ => format!("{hex} ([{}])", self.short_fingerprint),
        }
    }
}

/// Resolves a `--allow` / `--peer` selector strictly against verified Layer-0
/// `state.active_devices()` and decrypted `DirectorySnapshot`:
/// - Accepts a 64-hex `Ed25519PublicKey` (verified active in `state`; if `require_host`,
///   verified `state.is_host_active`).
/// - Accepts `@handle/device` or `handle/device` (strips optional single leading `@`, splits
///   on first `/`, matches `normalize_member_handle` + `device_name_matches_query`).
/// - Fails closed on bare `@handle` (without `/device`), listing every active device under
///   that handle so the caller can pick an exact `@handle/device`.
/// - Fails closed on ambiguity, listing every matching active device's `[XXXX-XXXX]`
///   short fingerprint AND full 64-hex `peer_id` so the user can disambiguate cleanly.
pub fn resolve_pen_peer_selector(
    state: &AuthorityState,
    directory: Option<&DirectorySnapshot>,
    raw: &str,
    require_host: bool,
) -> anyhow::Result<ResolvedPenPeer> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("peer selector must not be empty (expected 64-hex peer_id or @handle/device)");
    }

    if let Some(pk) = parse_exact_64_hex_pubkey(trimmed)? {
        if state.revoked_pubkeys().contains(&pk) {
            bail!("peer {} has been revoked in this pen", pk.to_hex());
        }
        let Some(dev_rec) = state.active_devices().get(&pk) else {
            bail!("peer {} is not an active device in this pen", pk.to_hex());
        };
        let is_host = dev_rec.is_host && state.is_host_active(&pk);
        if require_host && !is_host {
            bail!(
                "peer {} is not an active server (is_host=true) in this pen",
                pk.to_hex()
            );
        }
        let profile = directory.and_then(|d| d.members.get(&pk));
        return Ok(ResolvedPenPeer {
            peer_id: pk,
            handle: profile.map(|p| sanitize_device_name_for_render(&p.handle)),
            device_name: profile.map(|p| format_device_name_for_render(&p.device_name, &pk)),
            is_host,
            short_fingerprint: format_short_device_fingerprint(&pk),
        });
    }

    // 2. `@handle/device` or `handle/device`.
    let stripped = trimmed.strip_prefix('@').unwrap_or(trimmed);
    let Some((raw_handle, raw_device)) = stripped.split_once('/') else {
        if let Ok(norm_handle) = normalize_member_handle(stripped)
            && let Some(dir) = directory
        {
            let mut active_devs: Vec<(String, String, bool)> = state
                .active_devices()
                .iter()
                .filter_map(|(pk, dev_rec)| {
                    let profile = dir.members.get(pk)?;
                    if normalize_member_handle(&profile.handle).ok().as_deref()
                        != Some(norm_handle.as_str())
                    {
                        return None;
                    }
                    let dev_name = format_device_name_for_render(&profile.device_name, pk);
                    let is_host = dev_rec.is_host && state.is_host_active(pk);
                    Some((dev_name, format_short_device_fingerprint(pk), is_host))
                })
                .collect();
            active_devs.sort();
            if !active_devs.is_empty() {
                let mut listing = String::new();
                for (dev_name, fp, is_host) in &active_devs {
                    let host_tag = if *is_host { " (SERVER)" } else { "" };
                    listing.push_str(&format!(
                        "\n  - @{}/{} [{}]{host_tag}",
                        sanitize_cli_display(&norm_handle),
                        sanitize_cli_display(dev_name),
                        fp
                    ));
                }
                bail!(
                    "invalid peer selector '{}': expected a 64-hex peer_id or @handle/device.\nActive devices for @{}:{listing}",
                    sanitize_cli_display(trimmed),
                    sanitize_cli_display(&norm_handle),
                );
            }
        }
        bail!(
            "invalid peer selector '{}': expected a 64-hex peer_id or @handle/device",
            sanitize_cli_display(trimmed)
        );
    };
    let dev_query = raw_device.trim();
    if raw_handle.trim().is_empty() || dev_query.is_empty() {
        bail!(
            "invalid peer selector '{}': expected a 64-hex peer_id or @handle/device",
            sanitize_cli_display(trimmed)
        );
    }

    let norm_handle = normalize_member_handle(raw_handle.trim())?;
    let Some(dir) = directory else {
        bail!(
            "no decrypted pen directory available to resolve '{}'; run `hogman status --sync` or pass a 64-hex peer_id",
            sanitize_cli_display(trimmed)
        );
    };

    let mut matches: Vec<ResolvedPenPeer> = Vec::new();
    for (pk, dev_rec) in state.active_devices() {
        let Some(profile) = dir.members.get(pk) else {
            continue;
        };
        if normalize_member_handle(&profile.handle).ok().as_deref() != Some(norm_handle.as_str()) {
            continue;
        }
        if !device_name_matches_query(&profile.device_name, dev_query) {
            continue;
        }
        matches.push(ResolvedPenPeer {
            peer_id: *pk,
            handle: Some(norm_handle.clone()),
            device_name: Some(format_device_name_for_render(&profile.device_name, pk)),
            is_host: dev_rec.is_host && state.is_host_active(pk),
            short_fingerprint: format_short_device_fingerprint(pk),
        });
    }
    matches.sort_by_key(|m| *m.peer_id.as_bytes());

    match matches.len() {
        0 => {
            let revoked_match = dir.members.iter().any(|(pk, profile)| {
                state.revoked_pubkeys().contains(pk)
                    && normalize_member_handle(&profile.handle).ok().as_deref()
                        == Some(norm_handle.as_str())
                    && device_name_matches_query(&profile.device_name, dev_query)
            });
            if revoked_match {
                bail!(
                    "peer '@{}/{}' matches a revoked device in this pen",
                    sanitize_cli_display(&norm_handle),
                    sanitize_cli_display(dev_query)
                );
            }
            bail!(
                "no active device matching '@{}/{}' found in pen directory",
                sanitize_cli_display(&norm_handle),
                sanitize_cli_display(dev_query)
            );
        }
        1 => {
            let chosen = matches.remove(0);
            if require_host && !chosen.is_host {
                bail!(
                    "peer '@{}/{}' [{}] ({}) is not an active server (is_host=true) in this pen",
                    sanitize_cli_display(&norm_handle),
                    sanitize_cli_display(chosen.device_name.as_deref().unwrap_or(dev_query)),
                    chosen.short_fingerprint,
                    chosen.peer_id.to_hex()
                );
            }
            Ok(chosen)
        }
        n => {
            let mut lines = String::new();
            for cand in &matches {
                let role = if cand.is_host { "SERVER" } else { "personal" };
                lines.push_str(&format!(
                    "\n  - @{}/{} [{}] ({role}) peer_id={}",
                    sanitize_cli_display(&norm_handle),
                    sanitize_cli_display(cand.device_name.as_deref().unwrap_or(dev_query)),
                    cand.short_fingerprint,
                    cand.peer_id.to_hex()
                ));
            }
            bail!(
                "peer selector '{}' is ambiguous ({n} matching active devices):{lines}\npass an exact 64-hex peer_id to disambiguate",
                sanitize_cli_display(trimmed)
            );
        }
    }
}

/// Verifies that `pen_slug` is locally active (not quarantined, pending deletion, or frozen)
/// and loads its verified Layer-0 [`AuthorityState`].
pub fn verify_pen_active_and_load_state(
    store: &mut ClientStore,
    pen_slug: &str,
) -> anyhow::Result<(PenClientRecord, AuthorityState)> {
    let rec = resolve_pen(store, pen_slug)?.clone();
    match rec.status {
        PenLifecycleStatus::Active => {}
        PenLifecycleStatus::Quarantined { .. } => {
            bail!(
                "pen '{}' is quarantined; run `hogman pen recover --pen {}` first",
                rec.pen_slug,
                rec.pen_slug
            );
        }
        PenLifecycleStatus::PendingDelete { .. } => {
            bail!(
                "pen '{}' is pending deletion; run `hogman pen cancel-delete {}` first",
                rec.pen_slug,
                rec.pen_slug
            );
        }
        PenLifecycleStatus::Frozen { .. } => {
            bail!(
                "pen '{}' is frozen due to a security conflict; run `hogman pen recover --pen {}` with your 24-word recovery phrase",
                rec.pen_slug,
                rec.pen_slug
            );
        }
    }
    let state = store
        .load_pen_authority_log(&rec.group_id)?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no local pen state found for '{}'; run `hogman status --sync --pen {}` first",
                rec.pen_slug,
                rec.pen_slug
            )
        })?;
    if state.is_frozen() {
        bail!(
            "pen '{}' is frozen due to a security conflict; run `hogman pen recover --pen {}` with your 24-word recovery phrase",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    if state.is_pending_delete() {
        bail!(
            "pen '{}' is pending deletion; run `hogman pen cancel-delete {}` first",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    Ok((rec, state))
}
