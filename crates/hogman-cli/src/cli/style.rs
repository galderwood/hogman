//! Shared ANSI terminal styling helpers for `hogman` CLI output.
//!
//! Strictly respects interactive TTY detection (`std::io::IsTerminal`), the `NO_COLOR`
//! environment convention (any non-empty value disables ANSI sequences), and `--json` mode.

use std::ffi::OsStr;
use std::io::IsTerminal;

pub const ANSI_RESET: &str = "\x1b[0m";
pub const ANSI_DIM: &str = "\x1b[2m";
/// Bold using the terminal's own default foreground (`39`), staying high-contrast on both
/// light-background (e.g. macOS Terminal.app "Basic") and dark-background terminals without
/// leaking prior colors (`#6029`).
pub const ANSI_BOLD: &str = "\x1b[1;39m";
/// Standard theme-aware ANSI colors (31-36 without `1;` bold, so macOS Terminal.app's default
/// "Use bright colors for bold text" setting does not wash them out to pastel/pale yellow on
/// light backgrounds).
pub const ANSI_RED: &str = "\x1b[31m";
pub const ANSI_GREEN: &str = "\x1b[32m";
pub const ANSI_GOLD: &str = "\x1b[33m";
pub const ANSI_CYAN: &str = "\x1b[36m";

/// Standard human-mode prose wrap width for CLI output.
pub const WRAP_WIDTH: usize = 78;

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

/// Returns `true` when ANSI color codes should be emitted to stderr for non-JSON human output.
pub fn stderr_color(json: bool) -> bool {
    !json
        && should_use_color(
            std::io::stderr().is_terminal(),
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

pub(crate) fn dim(text: &str, use_color: bool) -> String {
    wrap(ANSI_DIM, text, use_color)
}

pub(crate) fn heading(text: &str, use_color: bool) -> String {
    wrap(ANSI_BOLD, text, use_color)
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

/// Returns the visible character width of `s`, ignoring ANSI CSI SGR escape sequences (`\x1b[...m`).
fn visible_char_len(s: &str) -> usize {
    let mut len = 0usize;
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.clone().next() == Some('[') {
            let _ = chars.next();
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
            continue;
        }
        len += 1;
    }
    len
}

/// Wraps prose paragraphs to at most `width` visible columns using `first_indent` for the very
/// first line and `cont_indent` for wrapped continuation lines and subsequent paragraphs.
///
/// Never splits URLs, flags, hashes, or other whitespace-delimited tokens mid-token, and
/// preserves explicit `\n` line breaks.
pub(crate) fn wrap_indented(
    text: &str,
    width: usize,
    first_indent: &str,
    cont_indent: &str,
) -> String {
    if text.is_empty() {
        return String::new();
    }
    let first_indent_len = visible_char_len(first_indent);
    let cont_indent_len = visible_char_len(cont_indent);
    let mut out_lines: Vec<String> = Vec::new();

    for (para_idx, para) in text.split('\n').enumerate() {
        let mut tokens = para.split_whitespace();
        let Some(first_tok) = tokens.next() else {
            if para_idx == 0 {
                out_lines.push(first_indent.trim_end().to_owned());
            } else {
                out_lines.push(String::new());
            }
            continue;
        };

        let extra_spaces = if para_idx > 0 {
            para.bytes().take_while(|&b| b == b' ').count()
        } else {
            0
        };
        let (line_indent, line_indent_len) = if para_idx == 0 {
            (first_indent.to_owned(), first_indent_len)
        } else if extra_spaces > 0 {
            (
                format!("{cont_indent}{}", " ".repeat(extra_spaces)),
                cont_indent_len + extra_spaces,
            )
        } else {
            (cont_indent.to_owned(), cont_indent_len)
        };

        let mut cur = format!("{line_indent}{first_tok}");
        let mut cur_len = line_indent_len + visible_char_len(first_tok);
        let wrap_indent = if extra_spaces > 0 {
            format!("{cont_indent}{}", " ".repeat(extra_spaces))
        } else {
            cont_indent.to_owned()
        };
        let wrap_indent_len = cont_indent_len + extra_spaces;

        for tok in tokens {
            let tok_len = visible_char_len(tok);
            if cur_len + 1 + tok_len <= width {
                cur.push(' ');
                cur.push_str(tok);
                cur_len += 1 + tok_len;
            } else {
                out_lines.push(cur);
                cur = format!("{wrap_indent}{tok}");
                cur_len = wrap_indent_len + tok_len;
            }
        }
        out_lines.push(cur);
    }

    out_lines.join("\n")
}

/// Formats a Unix timestamp (seconds since 1970-01-01 00:00:00 UTC) as a concise human-readable
/// UTC date/time string like `2026-12-24 22:15 UTC` without external date-library dependencies.
pub(crate) fn format_unix_brief(ts_unix: i64) -> String {
    let days = ts_unix.div_euclid(86_400);
    let secs_of_day = ts_unix.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;

    // Howard Hinnant's proleptic Gregorian civil_from_days algorithm (exact for all i64 timestamps).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!("{y:04}-{m:02}-{d:02} {hour:02}:{minute:02} UTC")
}

/// Formats the leading 8 hex characters of a key or grant ID as `XXXX-XXXX` (matching
/// [`crate::ops::format_short_device_fingerprint`]).
pub(crate) fn short_hex_fingerprint(hex_str: &str) -> String {
    if hex_str.len() >= 8 && hex_str.is_ascii() {
        format!(
            "{}-{}",
            hex_str[0..4].to_ascii_uppercase(),
            hex_str[4..8].to_ascii_uppercase()
        )
    } else {
        hex_str.to_owned()
    }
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
            dim("seq=1", false),
            heading("Pen status", false),
            pen_name("k7m2x9q4", false),
            url("https://home.p.hogpen.network/", false),
            code("482-917", false),
            ok("[PASS]", false),
            warn("[WARN]", false),
            error("[FAIL]", false),
        ] {
            assert!(
                !rendered.contains('\x1b'),
                "unexpected ANSI escape in {rendered:?}"
            );
        }

        assert!(dim("seq=1", true).contains("\x1b[2m"));
        assert!(dim("seq=1", true).ends_with("\x1b[0m"));
        assert!(heading("Pen status", true).contains("\x1b[1;39m"));
        assert!(heading("Pen status", true).ends_with("\x1b[0m"));
        assert!(code("482-917", true).contains("\x1b[33m"));
        assert!(code("482-917", true).ends_with("\x1b[0m"));

        // Never emit hardcoded bright/white 90-97 foreground codes that vanish on light terminals (#6029).
        for styled in [
            heading("Heading", true),
            pen_name("k7m2x9q4", true),
            url("https://home.p.hogpen.network/", true),
            code("482-917", true),
            ok("[OK]", true),
            warn("[WARN]", true),
            error("[FAIL]", true),
        ] {
            for bright in ["91m", "92m", "93m", "96m", "97m"] {
                assert!(
                    !styled.contains(bright),
                    "styled CLI output must not hardcode bright code {bright}: {styled:?}"
                );
            }
        }
    }

    #[test]
    fn wrap_indented_wraps_prose_preserves_newlines_and_never_splits_long_tokens() {
        let wrapped = wrap_indented("alpha beta gamma delta epsilon", 18, "  ", "    ");
        assert_eq!(wrapped, "  alpha beta gamma\n    delta epsilon");

        let long_url = "https://very-long-share-name--myfarm.p.hogpen.network/path/to/resource";
        let with_url = wrap_indented(&format!("Open {long_url} now."), 30, "Note: ", "      ");
        assert!(
            with_url.contains(long_url),
            "URL must never split: {with_url}"
        );
        let lines: Vec<&str> = with_url.lines().collect();
        assert_eq!(lines[0], "Note: Open");
        assert_eq!(lines[1], format!("      {long_url}"));
        assert_eq!(lines[2], "      now.");

        let multi = wrap_indented(
            "first paragraph\n\nsecond paragraph",
            40,
            "Error: ",
            "       ",
        );
        assert_eq!(multi, "Error: first paragraph\n\n       second paragraph");

        let colored_prefix = format!("{} ", error("Error:", true));
        let colored_wrapped = wrap_indented("short words here", 14, &colored_prefix, "       ");
        assert_eq!(
            colored_wrapped,
            format!("{colored_prefix}short\n       words\n       here")
        );
    }

    #[test]
    fn format_unix_brief_formats_known_utc_timestamps() {
        assert_eq!(format_unix_brief(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_unix_brief(951_782_400), "2000-02-29 00:00 UTC");
        assert_eq!(format_unix_brief(1_709_251_140), "2024-02-29 23:59 UTC");
        assert_eq!(format_unix_brief(1_750_000_000), "2025-06-15 15:06 UTC");
        assert_eq!(format_unix_brief(1_798_150_500), "2026-12-24 22:15 UTC");
        assert_eq!(format_unix_brief(-86_400), "1969-12-31 00:00 UTC");
    }

    #[test]
    fn short_hex_fingerprint_formats_8_hex_pairs() {
        assert_eq!(short_hex_fingerprint("a1b2c3d4e5f60000"), "A1B2-C3D4");
        assert_eq!(short_hex_fingerprint("short"), "short");
    }
}
