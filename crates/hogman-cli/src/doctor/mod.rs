//! `hogman doctor` diagnostics: relay V3 / corporate proxy preflight, local daemon
//! socket ownership checks, Safari iCloud Private Relay conflict detection on macOS,
//! and local pen quarantine/equivocation inspection.

mod checks;
mod network;
mod probes;
mod state;
mod types;

#[cfg(test)]
mod tests;

pub use self::checks::run_doctor;
pub use self::network::collect_active_pen_relays;
pub use self::probes::{
    PrivateRelayObservation, PrivateRelayProbe, ProbeOutput, SystemPrivateRelayProbe,
    parse_macos_private_relay_output, parse_macos_private_relay_probe_outputs,
};
pub use self::state::{
    OwnedPenKeyInfo, StateResetPlan, backup_and_reset_state_dir, discover_local_owned_pens,
    plan_state_dir_backup,
};
pub use self::types::{
    CheckStatus, DOCTOR_PREFLIGHT_TIMEOUT, DoctorCheck, DoctorConfig, DoctorReport,
};
