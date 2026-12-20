//! DEC VT100-styled interactive terminal UI (`hogman vt100`).
//!
//! Security invariants:
//! - Strictly fails closed when stdin or stdout is not an interactive TTY.
//! - Restores raw mode, alternate screen, and cursor visibility on normal exit, error, and panic.
//! - Sanitizes every untrusted/dynamic string rendered to the terminal via [`sanitize_single_line`]
//!   or [`sanitize_multiline`], stripping 7-bit/8-bit ANSI escape sequences (CSI, OSC, DCS, SOS, PM,
//!   APC, nF, 2-byte ESC) and all `hogman_dag::is_forbidden_display_char` control/BiDi characters.
//! - Requires explicit operator confirmation before executing destructive or high-privilege actions
//!   (`/approve`, `/kick`, and door-knock approvals).

pub mod app;
pub mod commands;
pub mod door;
pub mod render;
pub mod sanitize;
pub mod state;
pub mod theme;

#[cfg(test)]
mod tests;

pub use app::{DoorController, DoorEvent, NoopDoorController};
pub use door::LiveDoorController;
pub use commands::{
    CommandContext, CommandOutcome, ConfirmAction, SlashCommand, evaluate_confirmation,
    execute_pending_confirmation, execute_slash_command, parse_slash_command,
};
pub use render::render;
pub use sanitize::{sanitize_multiline, sanitize_single_line};
pub use state::{
    ActiveDoorView, LogLevel, LogLine, PendingConfirmation, PendingDoorKnockView,
    ServiceHealthSummary, TuiSnapshot, TuiState, load_tui_snapshot,
};
pub use theme::Theme;
