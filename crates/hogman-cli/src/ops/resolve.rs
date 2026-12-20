//! Shared pen/Sub-Pen target parsing (`<pen>` or `<pen>/<subpen>`) and Layer-0-verified
//! device/handle/machine-name resolution (`#4414`, `#4416`, `#4424`, `#4429`, `#4434`).

use anyhow::bail;
use serde::{Deserialize, Serialize};

use hogman_dag::names::{validate_pen_slug, validate_subpen_slug};
use hogman_dag::{
    AuthorityState, DirectorySnapshot, DnsScopeCommit, Ed25519PublicKey, ScopeSalt, SubPenId,
    compute_dns_scope_commit, normalize_member_handle,
};

use super::membership::format_device_fingerprint;

/// Parsed `<pen>` or `<pen>/<subpen>` CLI/operation target (`#4414`, `#4424`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PenTarget {
    pub pen_slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpen_slug: Option<String>,
}

impl PenTarget {
    /// Formats back to `<pen>` or `<pen>/<subpen>`.
    pub fn display_target(&self) -> String {
        match &self.subpen_slug {
            Some(sp) => format!("{}/{sp}", self.pen_slug),
            None => self.pen_slug.clone(),
        }
    }
}

/// Strictly parses a `<pen>` or `<pen>/<subpen>` target string.
///
/// Accepts 0 or 1 `/`, rejects empty segments, leading/trailing `/`, or `> 1` `/`,
/// and validates `pen_slug` via [`validate_pen_slug`] and optional `subpen_slug` via
/// [`validate_subpen_slug`].
pub fn parse_pen_target(raw: &str) -> anyhow::Result<PenTarget> {
    if raw.is_empty() || raw != raw.trim() {
        bail!("invalid pen target {raw:?}: must be non-empty without surrounding whitespace");
    }
    let slash_count = raw.bytes().filter(|&b| b == b'/').count();
    if slash_count > 1 {
        bail!("invalid pen target {raw:?}: expected <pen> or <pen>/<subpen> (at most one '/')");
    }
    if let Some((pen_part, subpen_part)) = raw.split_once('/') {
        if pen_part.is_empty() || subpen_part.is_empty() {
            bail!(
                "invalid pen target {raw:?}: empty pen or sub-pen segment (expected <pen>/<subpen>)"
            );
        }
        validate_pen_slug(pen_part)?;
        validate_subpen_slug(subpen_part)?;
        Ok(PenTarget {
            pen_slug: pen_part.to_owned(),
            subpen_slug: Some(subpen_part.to_owned()),
        })
    } else {
        validate_pen_slug(raw)?;
        Ok(PenTarget {
            pen_slug: raw.to_owned(),
            subpen_slug: None,
        })
    }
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
    pub fn into_unambiguous_devices(self, query: &str) -> anyhow::Result<Vec<ResolvedDeviceCandidate>> {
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

    // 1. Exact 64-hex Ed25519PublicKey (bypasses `exclude_device`).
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let pk = Ed25519PublicKey::from_hex(&trimmed.to_ascii_lowercase())?;
        pk.validate()?;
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

    // Collect Layer-0-verified active devices (never accepting directory-only stale devices).
    let mut all_active: Vec<ResolvedDeviceCandidate> = state
        .active_devices()
        .keys()
        .copied()
        .filter_map(|pk| build_candidate(state, dir, pk))
        .collect();
    all_active.sort_by_key(|a| a.device_pubkey);

    let eligible: Vec<ResolvedDeviceCandidate> = all_active
        .iter()
        .filter(|c| !opts.require_host || c.is_host)
        .filter(|c| opts.exclude_device != Some(c.device_pubkey))
        .cloned()
        .collect();

    // 2. Exact normalized handle match in `dir.members`.
    if let Ok(norm_q) = normalize_member_handle(trimmed) {
        let matching_all: Vec<&ResolvedDeviceCandidate> = all_active
            .iter()
            .filter(|c| {
                c.handle
                    .as_deref()
                    .and_then(|h| normalize_member_handle(h).ok())
                    .is_some_and(|h| h == norm_q)
            })
            .collect();
        if !matching_all.is_empty() {
            let mut matching_eligible: Vec<ResolvedDeviceCandidate> = eligible
                .iter()
                .filter(|c| {
                    c.handle
                        .as_deref()
                        .and_then(|h| normalize_member_handle(h).ok())
                        .is_some_and(|h| h == norm_q)
                })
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
        1 => Ok(ResolvedDeviceMatch::UniqueDeviceName(name_matches.remove(0))),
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
                if opts.require_host { "server" } else { "device" }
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

/// Resolves a Sub-Pen by `subpen_slug` from the verified `DirectorySnapshot` and cross-checks
/// its salted `dns_scope_commit` against Layer-0 `state.subpen_commits()` fail-closed.
pub fn resolve_verified_subpen(
    state: &AuthorityState,
    dir: &DirectorySnapshot,
    subpen_slug: &str,
) -> anyhow::Result<(SubPenId, ScopeSalt, DnsScopeCommit)> {
    validate_subpen_slug(subpen_slug)?;
    let Some((sp_id, salt)) = dir
        .subpens
        .iter()
        .find(|(_, profile)| profile.slug == subpen_slug)
        .map(|(id, profile)| (*id, profile.scope_salt))
    else {
        bail!("Sub-Pen '{subpen_slug}' not found in pen directory");
    };
    let commit = compute_dns_scope_commit(&state.group_id(), subpen_slug, &salt)?;
    match state.subpen_commits().get(&sp_id) {
        Some(expected) if expected.ct_eq(&commit) => Ok((sp_id, salt, commit)),
        _ => bail!(
            "Sub-Pen '{subpen_slug}' (id={}) does not match active Layer-0 commitment",
            sp_id.to_hex()
        ),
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
