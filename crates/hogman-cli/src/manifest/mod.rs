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
    ApplyJsonChange, ApplyJsonElevation, ApplyJsonOutput, ApplyJsonPen, ApplyJsonServiceChange,
    ApplyJsonServiceOutcome, ApplyOptions, ApplyPenOutcome, ApplyPenStatus, ApplyPromptIo,
    ApplyReport, ApplyServiceOutcome, ApplyServiceStatus, StdApplyPromptIo, apply_manifest_with_io,
    apply_manifest_with_io_and_service_runtime,
};
pub use export::{ExportOptions, ExportReport, export_manifest, export_manifest_with_home};
pub use schema::{
    ABSOLUTE_PATH_ERROR_MSG, AllowManifestValue, ConnectManifestEntry, HogmanManifest,
    ListenerManifestEntry, MANIFEST_VERSION, MAX_MANIFEST_FILE_BYTES, PenManifest,
    ServiceManifestEntry, ShareManifestEntry, UTF16_BOM_ERROR_MSG, expand_listener_placeholders,
    expand_service_placeholders, parse_manifest_bytes, resolve_system_home_dir,
    shorten_listener_home_placeholder, shorten_service_placeholders,
    sniff_and_decode_manifest_utf8, validate_manifest_absolute_path,
};
pub use validate::{
    ElevationFlag, ElevationItem, PenPlan, PlanDiffItem, PlanDiffOp, PlannedManifest,
    ServiceDiffItem, ServicesPlan, format_apply_plan,
};
#[cfg(all(test, unix))]
pub(crate) use validate::validate_persist_connect_unix_bind_target;
