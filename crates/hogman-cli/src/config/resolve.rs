use anyhow::bail;

use crate::state::{ClientStore, PenLifecycleStatus};

use super::types::HogmanConfig;

/// Result of resolving an optional `--pen` CLI argument against local `ClientStore` + `HogmanConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPenArg {
    /// Resolved pen slug (or explicit 64-hex GroupId passed by the user).
    pub pen: String,
    /// `true` iff resolved implicitly without an explicit `--pen` flag.
    pub implicit: bool,
}

/// Shared default-pen resolver (`#4649`):
/// 1. Explicit `--pen` argument -> returned directly (`implicit = false`).
/// 2. If `store` has a **sole active pen**, return it (`implicit = true`).
/// 3. If `allow_multi_default` is `true` and `config.default_pen` is set, **re-verify** it is
///    active in `store` on every read (fail closed if stale, missing, or quarantined/frozen,
///    instructing the user to run `hogman pen use --clear` or pass `--pen`).
/// 4. Otherwise fail closed listing active pen slugs (or telling user to `init`/`join`).
pub fn resolve_effective_pen_arg(
    store: &ClientStore,
    config: &HogmanConfig,
    explicit_pen: Option<&str>,
    allow_multi_default: bool,
) -> anyhow::Result<ResolvedPenArg> {
    if let Some(raw) = explicit_pen {
        return Ok(ResolvedPenArg {
            pen: raw.to_owned(),
            implicit: false,
        });
    }

    let mut active_slugs: Vec<String> = store
        .list_pens()
        .into_iter()
        .filter(|r| matches!(r.status, PenLifecycleStatus::Active))
        .map(|r| r.pen_slug.clone())
        .collect();
    active_slugs.sort();

    if active_slugs.len() == 1 {
        return Ok(ResolvedPenArg {
            pen: active_slugs.remove(0),
            implicit: true,
        });
    }

    if allow_multi_default && let Some(ref configured) = config.default_pen {
        match store.find_by_slug(configured) {
            Some(rec) if matches!(rec.status, PenLifecycleStatus::Active) => {
                return Ok(ResolvedPenArg {
                    pen: rec.pen_slug.clone(),
                    implicit: true,
                });
            }
            Some(rec) => {
                let state_desc = match &rec.status {
                    PenLifecycleStatus::Quarantined { .. } => "quarantined",
                    PenLifecycleStatus::Frozen { .. } => "frozen",
                    PenLifecycleStatus::PendingDelete { .. } => "pending delete",
                    PenLifecycleStatus::Active => unreachable!(),
                };
                bail!(
                    "configured default_pen '{}' in config.json is {state_desc}; run `hogman pen use --clear` or pass --pen <slug>",
                    crate::cli::sanitize_cli_display(configured)
                );
            }
            None => {
                bail!(
                    "configured default_pen '{}' in config.json is no longer present in local state; run `hogman pen use --clear` or pass --pen <slug>",
                    crate::cli::sanitize_cli_display(configured)
                );
            }
        }
    }

    if active_slugs.is_empty() {
        bail!(
            "no active pens found locally; run `hogman init` or `hogman knock` first, or pass --pen <slug>"
        );
    }

    if allow_multi_default {
        bail!(
            "multiple active pens found ({}); pass --pen <slug> or set a default with `hogman pen use <slug>`",
            active_slugs.join(", ")
        );
    } else {
        bail!(
            "multiple active pens found ({}); pass --pen <slug> explicitly",
            active_slugs.join(", ")
        );
    }
}
