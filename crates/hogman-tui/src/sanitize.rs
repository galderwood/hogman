//! Strict ANSI escape sequence stripper and Unicode display-control escaper ("ANSI bomb" protection).
//!
//! Strips all 7-bit and 8-bit terminal escape sequences before escaping every remaining character
//! matching [`hogman_dag::is_forbidden_display_char`] (C0 `< 0x20`, DEL `0x7F`, C1
//! `U+0080..=U+009F`, BiDi overrides/isolates, zero-width chars, line/paragraph separators,
//! variation selectors, Unicode tags, and BOM) as `\u{xxxx}`, matching
//! `hogman_client_core::sanitize_cli_display`.

use hogman_dag::is_forbidden_display_char;

/// Consumes a CSI parameter/intermediate/final sequence after its introducer (`ESC [` or `U+009B`).
///
/// Stops cleanly on the final byte (`0x40..=0x7E`), EOF, or any unexpected byte outside the
/// CSI grammar (without consuming the unexpected byte so following escapes are still parsed).
fn consume_csi(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    let mut in_intermediates = false;
    while let Some(&c) = chars.peek() {
        let cp = c as u32;
        if (0x30..=0x3F).contains(&cp) {
            if in_intermediates {
                // Parameter byte after intermediate byte is malformed; stop without consuming.
                break;
            }
            chars.next();
        } else if (0x20..=0x2F).contains(&cp) {
            in_intermediates = true;
            chars.next();
        } else if (0x40..=0x7E).contains(&cp) {
            // Final byte terminates CSI.
            chars.next();
            break;
        } else {
            // Unexpected control, non-ASCII, or new ESC introducer; abort sequence cleanly.
            break;
        }
    }
}

/// Consumes an OSC sequence (`ESC ]` or `U+009D`) until BEL (`\x07`), ST (`ESC \`),
/// C1 ST (`U+009C`), or EOF.
fn consume_osc(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(c) = chars.next() {
        if c == '\x07' || c == '\u{009C}' {
            break;
        }
        if c == '\x1b' && chars.peek() == Some(&'\\') {
            chars.next();
            break;
        }
    }
}

/// Consumes a control-string sequence (DCS `P`/`U+0090`, SOS `X`/`U+0098`,
/// PM `^`/`U+009E`, APC `_`/`U+009F`) until ST (`ESC \`), C1 ST (`U+009C`), or EOF.
fn consume_string_seq(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(c) = chars.next() {
        if c == '\u{009C}' {
            break;
        }
        if c == '\x1b' && chars.peek() == Some(&'\\') {
            chars.next();
            break;
        }
    }
}

/// Strips all 7-bit and 8-bit ANSI escape sequences from `raw` while preserving ordinary text
/// (including `\n`, `\r`, and `\t` for downstream line/whitespace handling).
fn strip_all_escape_sequences(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\x1b' => match chars.peek().copied() {
                // 7-bit CSI: ESC [
                Some('[') => {
                    chars.next();
                    consume_csi(&mut chars);
                }
                // 7-bit OSC: ESC ]
                Some(']') => {
                    chars.next();
                    consume_osc(&mut chars);
                }
                // 7-bit control strings: DCS (P), SOS (X), PM (^), APC (_)
                Some('P' | 'X' | '^' | '_') => {
                    chars.next();
                    consume_string_seq(&mut chars);
                }
                // nF sequences: ESC (0x20..=0x2F)+ (0x30..=0x7E)
                Some(next) if (0x20..=0x2F).contains(&(next as u32)) => {
                    chars.next();
                    while let Some(&c) = chars.peek() {
                        let cp = c as u32;
                        if (0x20..=0x2F).contains(&cp) {
                            chars.next();
                        } else if (0x30..=0x7E).contains(&cp) {
                            chars.next();
                            break;
                        } else {
                            break;
                        }
                    }
                }
                // 2-byte ESC sequences: ESC (0x30..=0x7E) (e.g., ESC c reset, ESC 7/8)
                Some(next) if (0x30..=0x7E).contains(&(next as u32)) => {
                    chars.next();
                }
                // Lone or truncated ESC at EOF or followed by control/non-ASCII: drop ESC only.
                _ => {}
            },
            // 8-bit C1 CSI
            '\u{009B}' => consume_csi(&mut chars),
            // 8-bit C1 OSC
            '\u{009D}' => consume_osc(&mut chars),
            // 8-bit C1 DCS / SOS / PM / APC
            '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => consume_string_seq(&mut chars),
            other => out.push(other),
        }
    }

    out
}

/// Formats an error message with invite tokens, door keys, and claim codes redacted and the
/// untrusted error value (including full `{err:#}` cause chain) sanitized before interpolation so
/// an unterminated escape sequence inside `err` cannot swallow trusted surrounding text.
pub fn format_safe_error(prefix: &str, err: impl std::fmt::Display) -> String {
    let redacted = crate::registry_client::redact_invite_tokens(&format!("{err:#}"));
    format!("{prefix}: {}", sanitize_single_line(&redacted))
}

fn push_escaped_char(out: &mut String, ch: char) {
    out.push_str(&format!("\\u{{{:x}}}", ch as u32));
}

/// Sanitizes untrusted text for single-line TUI display.
///
/// Strips all 7-bit/8-bit escape sequences, normalizes `\r`, `\n`, and `\t` to single ASCII
/// spaces (collapsing consecutive whitespace introduced by normalization), and escapes every
/// remaining character matching [`hogman_dag::is_forbidden_display_char`] as `\u{xxxx}`.
pub fn sanitize_single_line(raw: &str) -> String {
    let stripped = strip_all_escape_sequences(raw);
    let mut out = String::with_capacity(stripped.len());
    let mut prev_was_space = false;

    for ch in stripped.chars() {
        match ch {
            '\r' | '\n' | '\t' => {
                if !out.is_empty() && !prev_was_space {
                    out.push(' ');
                    prev_was_space = true;
                }
            }
            c if is_forbidden_display_char(c) => {
                push_escaped_char(&mut out, c);
                prev_was_space = false;
            }
            ' ' => {
                if !prev_was_space {
                    out.push(' ');
                    prev_was_space = true;
                }
            }
            c => {
                out.push(c);
                prev_was_space = false;
            }
        }
    }

    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Escapes control and forbidden display characters for a live editable [`ModalInput`] without
/// collapsing consecutive spaces or stripping trailing spaces, so spaces typed by the operator
/// remain visibly intact under the cursor.
pub fn escape_live_input_preserving_spaces(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\r' | '\n' | '\t' => out.push(' '),
            c if is_forbidden_display_char(c) => push_escaped_char(&mut out, c),
            c => out.push(c),
        }
    }
    out
}

/// Sanitizes untrusted text for multi-line TUI display.
///
/// Escape sequences are stripped across the full input *before* splitting on `\n` / `\r\n` so
/// cross-line OSC/DCS/SOS/PM/APC payloads cannot leak trailing lines. Tabs are expanded to two
/// spaces, interior `\r` becomes a space, and every remaining character matching
/// [`hogman_dag::is_forbidden_display_char`] is escaped as `\u{xxxx}`.
pub fn sanitize_multiline(raw: &str) -> Vec<String> {
    let stripped = strip_all_escape_sequences(raw);
    stripped
        .split('\n')
        .map(|segment| {
            let segment = segment.strip_suffix('\r').unwrap_or(segment);
            let mut line = String::with_capacity(segment.len());
            for ch in segment.chars() {
                match ch {
                    '\t' => line.push_str("  "),
                    '\r' => line.push(' '),
                    c if is_forbidden_display_char(c) => push_escaped_char(&mut line, c),
                    c => line.push(c),
                }
            }
            line
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::format_safe_error;

    #[test]
    fn format_safe_error_preserves_anyhow_root_causes_and_redacts_secrets() {
        let root = anyhow::anyhow!("registry rejected PIG-AB12-CD34 and hoginv_secret99");
        let mid = root.context("sync step failed");
        let outer = mid.context("background sync error");

        let rendered = format_safe_error("Sync failed", outer);
        assert_eq!(
            rendered,
            "Sync failed: background sync error: sync step failed: registry rejected [REDACTED_CLAIM_CODE] and [REDACTED_INVITE_TOKEN]"
        );
        assert!(!rendered.contains("PIG-AB12-CD34"));
        assert!(!rendered.contains("hoginv_secret99"));
    }
}
