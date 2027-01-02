//! DEC VT100-styled `lazygit`-layout interactive terminal UI (`hogman vt100`) and pure-Rust
//! cross-platform raw-mode secret prompt engine.
//!
//! Reads compile-time `dev-client` (`hogman-dev`, D-117) isolation directly from
//! [`hogman_client_core::dev_guard::IS_DEV_CLIENT`] without defining a local `dev-client`
//! feature (`RT-12a`).
//!
//! Security invariants:
//! - Strictly fails closed when stdin or stdout is not an interactive TTY (and rejects `--json`).
//! - Restores raw mode, alternate screen, bracketed paste, and cursor visibility on normal exit,
//!   error, and panic (mouse capture is strictly OFF).
//! - Sanitizes every untrusted/dynamic string rendered to the terminal via [`sanitize_single_line`]
//!   or [`sanitize_multiline`], stripping 7-bit/8-bit ANSI escape sequences (CSI, OSC, DCS, SOS,
//!   PM, APC, nF, 2-byte ESC) and escaping all `hogman_dag::is_forbidden_display_char`
//!   control/BiDi characters as `\u{xxxx}`.
//! - Emits zero `\x1b` bytes into Ratatui `Buffer` cells; validated HTTPS OSC 8 hyperlinks and
//!   allowlisted OSC 52 clipboard payloads are emitted post-flush, with OSC 8 cleared under modals.
//! - Requires explicit typed confirmation (`y`/`yes` + `Enter`, 6-digit SAS, or exact
//!   case-sensitive `KICK`, `OWNER-HANDLE`, or restore handle + `Enter`) with 500ms `Enter`
//!   debounce, key-repeat rejection, and bracketed paste blocking before executing destructive or
//!   privileged actions.

#![forbid(unsafe_code)]

pub mod app;
pub mod commands;
pub mod config;
pub mod osc52;
pub mod osc8;
pub mod pobox_door;
pub mod render;
pub mod sanitize;
pub mod secret_prompt;
pub mod state;
pub mod theme;
pub mod tracing_sink;

#[cfg(test)]
mod tests;

pub(crate) use hogman_client_core::{config as client_config, registry_client};
pub(crate) use hogman_desktop_platform::service;
pub(crate) use hogman_daemon::{daemon, native_host};

pub(crate) mod ops {
    pub use hogman_client_ops::ops::*;
    pub use hogman_host_ops::{publish_share_for_pen, remove_share_for_pen, sync_pen_once};
}

pub(crate) mod client_state {
    pub use hogman_client_core::state::*;
    pub use hogman_owner_keys::*;
}

pub use app::{
    AttachDoorOutcome, DoorController, DoorEvent, DoorKnockDecision, DoorKnockResolution,
    TuiLaunchConfig, run_terminal_with_door, run_terminal_with_door_and_cache,
};
pub use commands::{
    ActionReport, CommandContext, DoctorCheckStatus, DoctorCheckView, DoctorFuture, DoctorRunner,
    ModalConfirmDecision, check_pen_mutable, evaluate_modal_confirmation,
    format_in_flight_interrupt_warning,
};
pub use config::{
    DEFAULT_REFRESH_SECS, MAX_MUTED_PENS, MAX_REFRESH_SECS, MAX_VT100_CONFIG_BYTES,
    MIN_REFRESH_SECS, VT100_CONFIG_FILENAME, Vt100ClipboardMode, Vt100Config, Vt100ConfigLoad,
    Vt100DefaultPanel, Vt100DefaultTab, Vt100ThemePreset, Vt100TimeFormat, Vt100Timezone,
    load_vt100_config, vt100_config_path,
};
pub use osc52::{
    ClipboardError, ClipboardStrategy, copy_to_clipboard, copy_to_clipboard_with_mode,
    detect_clipboard_strategy, detect_clipboard_strategy_for_mode, encode_osc52_sequence,
    validate_clipboard_payload,
};
pub use pobox_door::PoboxDoorController;
pub use render::{RenderOutput, render, render_with_output};
pub use sanitize::{
    escape_live_input_preserving_spaces, format_safe_error, sanitize_multiline,
    sanitize_single_line,
};
pub use state::{
    ActiveDoorView, CONFIRM_ENTER_DEBOUNCE, ComposeField, ComposeMode, DoorPanelRow,
    DoorTtlPreset, FocusPanel, LogLevel, LogLine, MAX_INPUT_BYTES, MemberGroupView,
    MemberPanelRow, ModalInput, ModalInputInsert, ModalState, NewShareField, PanelListState,
    PenPendingApprovals, PendingDoorKnockView, PendingRequestItem, PersistedDoorBanner, RightTab,
    ServiceHealthSummary, TuiSnapshot, TuiState, load_tui_snapshot,
};
pub use theme::{
    ColorCapability, Theme, detect_color_capability, detect_color_capability_from,
    downgrade_color, rgb_to_xterm256,
};
pub use tracing_sink::{
    TuiAwareMakeWriter, activate_daemon_log_sink, activate_tui_tracing_sink,
    deactivate_daemon_log_sink, deactivate_tui_tracing_sink, is_tui_active,
};
