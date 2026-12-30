//! Declarative `hogman.toml` (`version = 1`) 11-field schema, Phase 0 validation & 3-trigger
//! elevation gate (`E1`–`E3`), read-only secret-free `hogman export`, and 4-phase pre-validated
//! `hogman apply`.
//!
//! Security boundary (`#5608`): this module operates strictly on `ClientStore` and
//! `&dyn HotKeychainStore` — it NEVER opens `OwnerKeyVault` or touches `sk_owner`.

#![forbid(unsafe_code)]

mod apply;
mod export;
mod schema;
mod validate;

#[cfg(test)]
mod tests;

pub use apply::{
    ApplyJsonChange, ApplyJsonElevation, ApplyJsonOutput, ApplyJsonPen, ApplyOptions,
    ApplyPenOutcome, ApplyPenStatus, ApplyPromptIo, ApplyReport, StdApplyPromptIo,
    apply_manifest_with_io,
};
pub use export::{ExportOptions, ExportReport, export_manifest};
pub use schema::{
    ABSOLUTE_PATH_ERROR_MSG, AllowManifestValue, ConnectManifestEntry, HogmanManifest,
    ListenerManifestEntry, MANIFEST_VERSION, MAX_MANIFEST_FILE_BYTES, PenManifest,
    ShareManifestEntry, UTF16_BOM_ERROR_MSG, parse_manifest_bytes, sniff_and_decode_manifest_utf8,
    validate_manifest_absolute_path,
};
pub use validate::{
    ElevationFlag, ElevationItem, PenPlan, PlanDiffItem, PlanDiffOp, PlannedManifest,
    format_apply_plan,
};
#[cfg(all(test, unix))]
pub(crate) use validate::validate_persist_connect_unix_bind_target;
