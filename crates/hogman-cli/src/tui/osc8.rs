//! Safe post-draw OSC 8 hyperlink validation and emission for `hogman vt100`.
//!
//! `ratatui` 0.30.2 strips `\x1b` inside `Span::styled_graphemes` and `Buffer::set_stringn`,
//! and `CellDiffOption::ForcedWidth` has diff bugs with overlay occlusion and monochrome ghosting.
//! Instead, `render_with_output` records validated [`Osc8Link`] descriptors out-of-band, never
//! placing `\x1b` into any `Buffer` cell, and [`emit_osc8_links`] writes them directly to the
//! terminal writer after `terminal.flush()`.
//!
//! Security invariants:
//! - Only `https://` URLs with strictly printable non-whitespace ASCII bytes (`0x21..=0x7E`),
//!   length `<= 255`, and NO control chars, ESC, BEL, ST, semicolon (`;`), backslash (`\`), or
//!   whitespace are accepted. Invalid URLs are **rejected**, never stripped/repaired.
//! - Visible link text (`label`) MUST equal `url` verbatim so terminals never spoof destinations.

use std::io::{self, Write};

use crossterm::cursor::MoveTo;
use crossterm::queue;
use crossterm::style::{
    Attribute, Color as CtColor, ResetColor, SetAttribute, SetBackgroundColor, SetForegroundColor,
};
use ratatui::style::{Color, Modifier, Style};

/// Maximum permitted byte length of an OSC 8 hyperlink URL.
pub const MAX_OSC8_URL_BYTES: usize = 255;

/// Validated hyperlink emitted directly to the terminal after `terminal.flush()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Osc8Link {
    pub x: u16,
    pub y: u16,
    pub url: String,
    pub label: String,
    pub style: Style,
}

/// Builds and strictly validates an `https://<fqdn>` share URL for OSC 8 emission.
///
/// Requires ASCII lowercase DNS hostname labels (`[a-z0-9-]`, length `1..=63`, no leading or
/// trailing hyphen, no double-dot, at least two labels, no port/path/query/fragment/userinfo).
pub fn build_validated_share_https_url(fqdn: &str) -> Option<String> {
    if fqdn.is_empty() {
        return None;
    }
    let labels: Vec<&str> = fqdn.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    for label in labels {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return None;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return None;
        }
    }
    let url = format!("https://{fqdn}");
    if validate_osc8_https_url(&url) {
        Some(url)
    } else {
        None
    }
}

/// Returns `true` iff `url` is a safe `https://` URL for OSC 8 emission.
///
/// Rejects (never strips) any URL that:
/// - does not start with `https://`,
/// - has no host body or exceeds [`MAX_OSC8_URL_BYTES`], or
/// - contains any byte outside printable non-whitespace ASCII `0x21..=0x7E`, or contains
///   semicolon (`;`) or backslash (`\`).
pub fn validate_osc8_https_url(url: &str) -> bool {
    const PREFIX: &str = "https://";
    if !url.starts_with(PREFIX) || url.len() <= PREFIX.len() || url.len() > MAX_OSC8_URL_BYTES {
        return false;
    }
    url.bytes()
        .all(|b| (0x21..=0x7E).contains(&b) && b != b';' && b != b'\\')
}

/// Writes validated OSC 8 hyperlinks directly to `writer` after the Ratatui buffer flush.
///
/// Re-validates both [`validate_osc8_https_url`] and `link.label == link.url` before emitting.
/// Invalid entries are silently skipped without writing any escape sequences.
pub fn emit_osc8_links<W: Write>(writer: &mut W, links: &[Osc8Link]) -> io::Result<()> {
    for link in links {
        if !validate_osc8_https_url(&link.url) || link.label != link.url {
            continue;
        }
        queue!(
            writer,
            MoveTo(link.x, link.y),
            SetAttribute(Attribute::Reset)
        )?;
        apply_style(writer, link.style)?;
        write!(
            writer,
            "\x1b]8;;{}\x1b\\{}\x1b]8;;\x1b\\",
            link.url, link.label
        )?;
        queue!(writer, SetAttribute(Attribute::Reset), ResetColor)?;
    }
    Ok(())
}

fn apply_style<W: Write>(writer: &mut W, style: Style) -> io::Result<()> {
    if let Some(fg) = style.fg {
        queue!(writer, SetForegroundColor(to_ct_color(fg)))?;
    }
    if let Some(bg) = style.bg {
        queue!(writer, SetBackgroundColor(to_ct_color(bg)))?;
    }
    let mods = style.add_modifier;
    if mods.contains(Modifier::BOLD) {
        queue!(writer, SetAttribute(Attribute::Bold))?;
    }
    if mods.contains(Modifier::DIM) {
        queue!(writer, SetAttribute(Attribute::Dim))?;
    }
    if mods.contains(Modifier::ITALIC) {
        queue!(writer, SetAttribute(Attribute::Italic))?;
    }
    if mods.contains(Modifier::UNDERLINED) {
        queue!(writer, SetAttribute(Attribute::Underlined))?;
    }
    if mods.contains(Modifier::REVERSED) {
        queue!(writer, SetAttribute(Attribute::Reverse))?;
    }
    Ok(())
}

fn to_ct_color(color: Color) -> CtColor {
    match color {
        Color::Reset => CtColor::Reset,
        Color::Black => CtColor::Black,
        Color::Red => CtColor::DarkRed,
        Color::Green => CtColor::DarkGreen,
        Color::Yellow => CtColor::DarkYellow,
        Color::Blue => CtColor::DarkBlue,
        Color::Magenta => CtColor::DarkMagenta,
        Color::Cyan => CtColor::DarkCyan,
        Color::Gray => CtColor::Grey,
        Color::DarkGray => CtColor::DarkGrey,
        Color::LightRed => CtColor::Red,
        Color::LightGreen => CtColor::Green,
        Color::LightYellow => CtColor::Yellow,
        Color::LightBlue => CtColor::Blue,
        Color::LightMagenta => CtColor::Magenta,
        Color::LightCyan => CtColor::Cyan,
        Color::White => CtColor::White,
        Color::Rgb(r, g, b) => CtColor::Rgb { r, g, b },
        Color::Indexed(i) => CtColor::AnsiValue(i),
    }
}
