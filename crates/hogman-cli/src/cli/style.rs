//! Shared ANSI terminal styling helpers for `hogman` CLI output.
//!
//! Strictly respects interactive TTY detection (`std::io::IsTerminal`), the `NO_COLOR`
//! environment convention (any non-empty value disables ANSI sequences), and `--json` mode.

use std::ffi::OsStr;
use std::io::IsTerminal;

pub const ANSI_RESET: &str = "\x1b[0m";
#[allow(dead_code)]
pub const ANSI_DIM: &str = "\x1b[2m";
pub const ANSI_RED: &str = "\x1b[1;91m";
pub const ANSI_GREEN: &str = "\x1b[1;92m";
pub const ANSI_GOLD: &str = "\x1b[1;93m";
pub const ANSI_CYAN: &str = "\x1b[1;96m";
pub const ANSI_WHITE: &str = "\x1b[1;97m";

/// Returns `true` only when the output stream is an interactive terminal and `NO_COLOR` is unset
/// or empty.
pub(crate) fn should_use_color(is_tty: bool, no_color: Option<&OsStr>) -> bool {
    is_tty && no_color.is_none_or(|v| v.is_empty())
}

/// Returns `true` when ANSI color codes should be emitted to stdout for non-JSON human output.
pub(crate) fn stdout_color(json: bool) -> bool {
    !json
        && should_use_color(
            std::io::stdout().is_terminal(),
            std::env::var_os("NO_COLOR").as_deref(),
        )
}

#[inline]
fn wrap(code: &str, text: &str, use_color: bool) -> String {
    if use_color {
        format!("{code}{text}{ANSI_RESET}")
    } else {
        text.to_owned()
    }
}

pub(crate) fn heading(text: &str, use_color: bool) -> String {
    wrap(ANSI_WHITE, text, use_color)
}

pub(crate) fn pen_name(text: &str, use_color: bool) -> String {
    wrap(ANSI_CYAN, text, use_color)
}

pub(crate) fn url(text: &str, use_color: bool) -> String {
    wrap(ANSI_CYAN, text, use_color)
}

pub(crate) fn code(text: &str, use_color: bool) -> String {
    wrap(ANSI_GOLD, text, use_color)
}

pub(crate) fn ok(text: &str, use_color: bool) -> String {
    wrap(ANSI_GREEN, text, use_color)
}

pub(crate) fn warn(text: &str, use_color: bool) -> String {
    wrap(ANSI_GOLD, text, use_color)
}

pub(crate) fn error(text: &str, use_color: bool) -> String {
    wrap(ANSI_RED, text, use_color)
}

#[allow(dead_code)]
pub(crate) fn dim(text: &str, use_color: bool) -> String {
    wrap(ANSI_DIM, text, use_color)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_color_and_non_tty_strip_all_ansi() {
        assert!(!should_use_color(false, None));
        assert!(!should_use_color(true, Some(OsStr::new("1"))));
        assert!(should_use_color(true, None));
        assert!(should_use_color(true, Some(OsStr::new(""))));

        for rendered in [
            heading("Pen status", false),
            pen_name("k7m2x9q4", false),
            url("https://home.p.hogpen.network/", false),
            code("482-917", false),
            ok("[PASS]", false),
            warn("[WARN]", false),
            error("[FAIL]", false),
            dim("secondary", false),
        ] {
            assert!(
                !rendered.contains('\x1b'),
                "unexpected ANSI escape in {rendered:?}"
            );
        }

        assert!(code("482-917", true).contains("\x1b[1;93m"));
        assert!(code("482-917", true).ends_with("\x1b[0m"));
    }
}
