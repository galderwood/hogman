//! `lazygit`-style DEC VT100 layout renderer for `hogman vt100`.
//!
//! Layout (`width >= 64 && height >= 16`):
//! - Top 1-row bar: brand, active pen + status, unified `daemon` health, right-priority alert
//!   badges (`[DOOR OPEN · <rem>]`, `[N PENDING]`, `[GMK!]`), and fail-loud `STATE ERROR` override.
//! - Left accordion rail (~34% width, 4 focusable panels `1`–`4`):
//!   `[1] Pens`, `[2] Members`, `[3] Shares`, `[4] Doors & Requests` (`Doors/Reqs` `< 34` cols).
//! - Right main pane (~66% width, non-focusable) with `[Details] Messages(N) Activity(!)` sub-tabs.
//! - Bottom 1-row context-sensitive keyhint bar / transient toast / non-blocking spinner.
//! - Inline modals rendered with `Clear` (unconditionally clearing `out.links` so OSC 8 hyperlinks
//!   never bleed over modals), including the full-width borderless `OpenDoorLive` band at `x = 0`.
//!
//! Security invariants:
//! - EVERY untrusted/dynamic string passes through [`sanitize_single_line`] or
//!   [`sanitize_multiline`] before entering a [`Span`] or [`Line`] (live editable modal inputs use
//!   [`super::sanitize::escape_live_input_preserving_spaces`]).
//! - Zero `\x1b` bytes are ever written into Ratatui `Buffer` cells.
//! - Post-draw OSC 8 hyperlinks are emitted ONLY for validated Web/Folder `https://<fqdn>` URLs
//!   when un-truncated, visible in the viewport, and `state.modal.is_none()` — NEVER for
//!   `HostShareKind::Stream`.
//! - 6-digit SAS verification codes are strictly hidden in passive list & detail views (`B1`) and
//!   rendered ONLY inside [`super::state::ModalState::ApproveKnock`].
//! - `NO_COLOR` (`Theme::monochrome()`) emits zero `Color::Rgb` values.

mod inspector;
mod modals;
mod panels;

use std::time::Instant;

use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Position, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Paragraph};

use super::config::{Vt100TimeFormat, Vt100Timezone};
use super::osc8::Osc8Link;
use super::pobox_door::format_remaining_ttl;
use super::sanitize::sanitize_single_line;
use super::state::{FocusPanel, LogLevel, RightTab, TuiState};
use super::theme::Theme;

use self::inspector::render_right_pane;
use self::modals::render_modal;
use self::panels::{render_left_accordion, render_single_left_panel};

/// Minimum terminal dimensions for the full 2-column `lazygit` layout.
pub const WIDE_LAYOUT_MIN_WIDTH: u16 = 64;
pub const WIDE_LAYOUT_MIN_HEIGHT: u16 = 16;

/// Full-width unbroken `hgd1.` door key length (94 ASCII chars).
pub const DOOR_KEY_RECOMMENDED_COLS: u16 = 94;

/// Side-channel OSC 8 links, modal geometry, right-pane max scroll, and cursor position produced
/// by [`render_with_output`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RenderOutput {
    pub links: Vec<Osc8Link>,
    pub modal_rect: Option<Rect>,
    pub cursor_pos: Option<Position>,
    pub right_max_scroll: usize,
}

/// Renders the entire `hogman vt100` frame purely from `state` and `theme`.
pub fn render(frame: &mut Frame<'_>, state: &TuiState, theme: &Theme) {
    let _ = render_with_output(frame, state, theme);
}

/// Renders the frame and returns post-draw OSC 8 links, right-pane scroll bounds, and cursor position.
pub fn render_with_output(frame: &mut Frame<'_>, state: &TuiState, theme: &Theme) -> RenderOutput {
    render_with_output_at(frame, state, theme, Instant::now())
}

/// Deterministic-clock variant of [`render_with_output`] used by unit tests to verify the 500ms
/// confirmation debounce indicator.
pub fn render_with_output_at(
    frame: &mut Frame<'_>,
    state: &TuiState,
    theme: &Theme,
    now: Instant,
) -> RenderOutput {
    let mut out = RenderOutput::default();
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return out;
    }

    frame.render_widget(Clear, area);
    frame.render_widget(Block::default().style(theme.base()), area);

    if area.height == 1 {
        render_top_bar(frame, area, state, theme);
        return out;
    }

    let bottom_h: u16 = if area.height >= 3 { 1 } else { 0 };
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(0),
            Constraint::Length(bottom_h),
        ])
        .split(area);

    render_top_bar(frame, chunks[0], state, theme);

    if chunks[1].height > 0 && chunks[1].width > 0 {
        if area.width >= WIDE_LAYOUT_MIN_WIDTH && area.height >= WIDE_LAYOUT_MIN_HEIGHT {
            render_wide_workspace(frame, chunks[1], state, theme, &mut out);
        } else {
            render_tiny_workspace(frame, chunks[1], state, theme, &mut out);
        }
    }

    if bottom_h > 0 {
        render_bottom_bar(frame, chunks[2], state, theme);
    }

    if let Some(ref modal) = state.modal {
        // Unconditionally clear post-draw OSC 8 links whenever ANY modal is active so hyperlinks
        // can never bleed through over a modal or borderless band.
        out.links.clear();
        out.cursor_pos = None;
        render_modal(frame, area, state, modal, theme, now, &mut out);
    }

    if let Some(pos) = out.cursor_pos {
        frame.set_cursor_position(pos);
    }
    out
}

// ---------------------------------------------------------------------------
// Top 1-Row Status Bar (Right-Priority Alert Badges)
// ---------------------------------------------------------------------------

fn render_top_bar(frame: &mut Frame<'_>, area: Rect, state: &TuiState, theme: &Theme) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let width = usize::from(area.width);
    let compact = area.width < 96;

    if state.snapshot.state_error.is_some() && state.active_pen_view().is_none() {
        let left = if compact {
            "[HÖGMAN] STATE ERROR — client_state.json unreadable"
        } else {
            "[HÖGMAN VT100] STATE ERROR — local client_state.json unreadable"
        };
        let right = if area.width >= 60 {
            "Press [D] for doctor"
        } else {
            "[D]"
        };
        let right_w = display_width(right);
        let left_budget = width.saturating_sub(right_w + 1);
        let left_trunc = truncate_to_width(left, left_budget);
        let gap = width.saturating_sub(display_width(&left_trunc) + right_w);
        let line = Line::from(vec![
            Span::styled(left_trunc, theme.err()),
            Span::styled(" ".repeat(gap), theme.err()),
            Span::styled(right, theme.err()),
        ]);
        frame.render_widget(Paragraph::new(line).style(theme.err()), area);
        return;
    }

    // 1. Build right-priority alert badges first so they NEVER clip at 80x24.
    let mut right_spans: Vec<(String, Style)> = Vec::new();
    let pen_view = state.active_pen_view();

    if state.snapshot.state_error.is_some() {
        right_spans.push(("[STATE ERROR]".to_owned(), theme.err()));
    }

    let open_door_rem = state
        .active_door
        .as_ref()
        .filter(|d| state.active_pen.as_deref() == Some(d.pen_slug.as_str()))
        .map(|d| sanitize_single_line(&d.expires_label))
        .or_else(|| {
            state
                .active_pen_persisted_door()
                .map(|d| format_remaining_ttl(d.expires_at_unix, crate::ops::unix_now_secs()))
        });
    if let Some(rem) = open_door_rem {
        let rem_short = rem.strip_suffix(" left").unwrap_or(&rem);
        right_spans.push((format!("[DOOR OPEN · {rem_short}]"), theme.banner()));
    }

    if let Some(p) = pen_view
        && p.local_is_owner
        && p.owner_vault_sealed
    {
        if state.is_pen_vault_unlocked(&p.group_id_hex) {
            right_spans.push(("[UNLOCKED]".to_owned(), theme.ok()));
        } else {
            right_spans.push(("[VAULT LOCKED]".to_owned(), theme.warn()));
        }
    }

    let pending_count = state
        .active_pen
        .as_deref()
        .map_or(0, |slug| state.pending_count_for_pen(slug));
    if pending_count > 0 {
        right_spans.push((format!("[{pending_count} PENDING]"), theme.warn()));
    }

    if let Some(slug) = state.active_pen.as_deref() {
        let active_xfrs = state.active_transfers_for_pen(slug);
        if active_xfrs.len() == 1 {
            right_spans.push((format!("[XFR {}%]", active_xfrs[0].percent()), theme.ok()));
        } else if active_xfrs.len() > 1 {
            let sum: u64 = active_xfrs.iter().map(|x| u64::from(x.percent())).sum();
            let avg = (sum / active_xfrs.len() as u64).min(100);
            right_spans.push((
                format!("[{} XFR {}%]", active_xfrs.len(), avg),
                theme.ok(),
            ));
        }
    }

    if state.any_unread_shout() {
        right_spans.push(("[SHOUT]".to_owned(), theme.warn()));
    }

    let show_gmk =
        pen_view.is_some_and(|p| p.local_is_owner && p.self_revokes_since_gmk_rotation > 0);
    if show_gmk {
        right_spans.push(("[GMK!]".to_owned(), theme.warn()));
    }

    let mut right_width: usize = 0;
    for (idx, (text, _)) in right_spans.iter().enumerate() {
        if idx > 0 {
            right_width += 1;
        }
        right_width += display_width(text);
    }

    // 2. Build left side within remaining display-width budget.
    let brand = if compact {
        "[HÖGMAN]"
    } else {
        "[HÖGMAN VT100]"
    };
    let pen_label = pen_view
        .map(|p| sanitize_single_line(&p.pen_slug))
        .or_else(|| state.active_pen.as_deref().map(sanitize_single_line))
        .unwrap_or_else(|| "(no pen)".to_owned());
    let pen_status = pen_view
        .map(|p| sanitize_single_line(&p.status))
        .unwrap_or_else(|| "none".to_owned());

    let daemon_ok = state.snapshot.daemon_running
        || state
            .snapshot
            .services
            .daemon
            .as_ref()
            .is_some_and(|s| s.running);
    let (daemon_label, daemon_style) = if daemon_ok {
        ("OK", theme.ok())
    } else {
        ("OFF", theme.warn())
    };

    let mut left_parts: Vec<(String, Style)> = vec![
        (brand.to_owned(), theme.bar()),
        (" ".to_owned(), theme.base()),
        (pen_label, theme.title()),
        (" ".to_owned(), theme.base()),
        (format!("[{pen_status}]"), status_style(&pen_status, theme)),
    ];
    if compact {
        left_parts.push((" D:".to_owned(), theme.dim()));
        left_parts.push((daemon_label.to_owned(), daemon_style));
    } else {
        left_parts.push((" daemon:".to_owned(), theme.dim()));
        left_parts.push((daemon_label.to_owned(), daemon_style));
    }

    let left_budget = if right_width > 0 {
        width.saturating_sub(right_width + 1)
    } else {
        width
    };
    let mut final_spans: Vec<Span<'static>> = Vec::new();
    let mut used_left: usize = 0;
    for (text, style) in left_parts {
        if used_left >= left_budget {
            break;
        }
        let rem = left_budget - used_left;
        let fitted = truncate_to_width(&text, rem);
        used_left += display_width(&fitted);
        final_spans.push(Span::styled(fitted, style));
    }

    if !right_spans.is_empty() {
        let gap = width.saturating_sub(used_left + right_width);
        if gap > 0 {
            final_spans.push(Span::styled(" ".repeat(gap), theme.base()));
        }
        for (idx, (text, style)) in right_spans.into_iter().enumerate() {
            if idx > 0 {
                final_spans.push(Span::styled(" ", theme.base()));
            }
            final_spans.push(Span::styled(text, style));
        }
    }

    frame.render_widget(
        Paragraph::new(Line::from(final_spans)).style(theme.base()),
        area,
    );
}

// ---------------------------------------------------------------------------
// Bottom 1-Row Keyhint / Toast / Spinner Bar
// ---------------------------------------------------------------------------

fn render_bottom_bar(frame: &mut Frame<'_>, area: Rect, state: &TuiState, theme: &Theme) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let width = usize::from(area.width);

    if let Some((ref label, frame_idx)) = state.busy_status {
        const SPINNER_FRAMES: [&str; 4] = ["|", "/", "-", "\\"];
        let glyph = SPINNER_FRAMES[frame_idx % SPINNER_FRAMES.len()];
        let left = format!("[{glyph}] {}", sanitize_single_line(label));
        let right = "Ctrl-C:quit";
        let line = format_two_col_row(&left, right, width, theme.warn(), theme.dim());
        frame.render_widget(Paragraph::new(line).style(theme.base()), area);
        return;
    }

    if let Some((level, ref msg, _)) = state.toast {
        let style = match level {
            LogLevel::Ok => theme.ok(),
            LogLevel::Warn => theme.warn(),
            LogLevel::Error => theme.err(),
            LogLevel::Info => theme.bright(),
        };
        let right = "?:help  q:quit";
        let line = format_two_col_row(&sanitize_single_line(msg), right, width, style, theme.dim());
        frame.render_widget(Paragraph::new(line).style(theme.base()), area);
        return;
    }

    let compact = area.width < 88;
    let left_hints: &[(&str, &str)] = if compact {
        match state.focus {
            FocusPanel::Pens => &[
                ("j/k", "pen"),
                ("o", "open"),
                ("m", "dm"),
                ("s", "shout"),
                ("r", "sync"),
                ("D", "doc"),
            ],
            FocusPanel::Members => &[
                ("j/k", "sel"),
                ("⏎", "exp"),
                ("m", "dm"),
                ("x", "kick"),
                ("y", "copy"),
            ],
            FocusPanel::Shares => &[
                ("j/k", "sel"),
                ("O", "web"),
                ("y", "copy"),
                ("n", "new"),
                ("x", "rem"),
                ("o", "door"),
            ],
            FocusPanel::DoorsRequests => &[
                ("j/k", "sel"),
                ("a", "appr"),
                ("o", "open"),
                ("c", "close"),
                ("y", "copy"),
            ],
        }
    } else {
        match state.focus {
            FocusPanel::Pens => &[
                ("j/k", "pen"),
                ("o", "open"),
                ("m", "dm"),
                ("s", "shout"),
                ("r", "sync"),
                ("D", "doctor"),
                ("y", "copy"),
            ],
            FocusPanel::Members => &[
                ("j/k", "sel"),
                ("⏎/Spc", "expand"),
                ("m", "dm"),
                ("x", "kick"),
                ("y", "copy"),
                ("o", "open"),
            ],
            FocusPanel::Shares => &[
                ("j/k", "sel"),
                ("O", "open-url"),
                ("y", "copy-url"),
                ("n", "new"),
                ("x", "remove"),
                ("o", "door"),
                ("r", "sync"),
            ],
            FocusPanel::DoorsRequests => &[
                ("j/k", "sel"),
                ("a", "approve"),
                ("o", "open"),
                ("c", "close"),
                ("y", "copy"),
                ("r", "sync"),
            ],
        }
    };
    let right_hints: &[(&str, &str)] = if compact {
        &[("←/→", "tabs"), ("?", "help"), ("q", "quit")]
    } else {
        &[
            ("←/→", "tabs"),
            ("Ctrl-U/D", "scroll"),
            ("?", "help"),
            ("q", "quit"),
        ]
    };
    let line = format_keyhints_bar(left_hints, right_hints, width, compact, theme);
    frame.render_widget(Paragraph::new(line).style(theme.base()), area);
}

fn format_keyhints_bar(
    left: &[(&str, &str)],
    right: &[(&str, &str)],
    width: usize,
    compact: bool,
    theme: &Theme,
) -> Line<'static> {
    if width == 0 {
        return Line::from(Vec::new());
    }
    let sep = if compact { " " } else { "  " };
    let sep_w = display_width(sep);

    let mut right_spans: Vec<Span<'static>> = Vec::new();
    let mut right_w: usize = 0;
    for (idx, &(key, label)) in right.iter().enumerate() {
        let item_w = display_width(key) + 1 + display_width(label);
        let needed = if idx > 0 { sep_w + item_w } else { item_w };
        if right_w + needed > width {
            break;
        }
        if idx > 0 {
            right_spans.push(Span::styled(sep, theme.dim()));
            right_w += sep_w;
        }
        right_spans.push(Span::styled(key.to_owned(), theme.bright()));
        right_spans.push(Span::styled(format!(":{label}"), theme.dim()));
        right_w += item_w;
    }

    let left_budget = if right_w > 0 {
        width.saturating_sub(right_w + 1)
    } else {
        width
    };
    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut left_w: usize = 0;
    for (idx, &(key, label)) in left.iter().enumerate() {
        let item_w = display_width(key) + 1 + display_width(label);
        let needed = if idx > 0 { sep_w + item_w } else { item_w };
        if left_w + needed > left_budget {
            break;
        }
        if idx > 0 {
            spans.push(Span::styled(sep, theme.dim()));
            left_w += sep_w;
        }
        spans.push(Span::styled(key.to_owned(), theme.bright()));
        spans.push(Span::styled(format!(":{label}"), theme.dim()));
        left_w += item_w;
    }

    let gap = width.saturating_sub(left_w + right_w);
    if gap > 0 {
        spans.push(Span::styled(" ".repeat(gap), theme.base()));
    }
    spans.extend(right_spans);
    Line::from(spans).style(theme.base())
}

// ---------------------------------------------------------------------------
// Wide 2-Column Workspace & Tiny Fallback
// ---------------------------------------------------------------------------

pub(super) fn compute_accordion_heights(total_h: u16, focus: FocusPanel) -> [u16; 4] {
    if total_h < 12 {
        let base = total_h / 4;
        let rem = total_h % 4;
        let mut hs = [base; 4];
        hs[focus.index()] = hs[focus.index()].saturating_add(rem);
        return hs;
    }
    let unfocused_h: u16 = if total_h >= 28 {
        6
    } else if total_h >= 20 {
        4
    } else {
        3
    };
    let focused_h = total_h.saturating_sub(unfocused_h.saturating_mul(3));
    let mut hs = [unfocused_h; 4];
    hs[focus.index()] = focused_h;
    hs
}

fn render_wide_workspace(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &TuiState,
    theme: &Theme,
    out: &mut RenderOutput,
) {
    let rail_w = ((u32::from(area.width) * 34) / 100)
        .clamp(24, 48)
        .min(u32::from(area.width.saturating_sub(20))) as u16;
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(rail_w), Constraint::Min(20)])
        .split(area);

    render_left_accordion(frame, cols[0], state, theme);
    render_right_pane(frame, cols[1], state, theme, out);
}

fn render_tiny_workspace(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &TuiState,
    theme: &Theme,
    out: &mut RenderOutput,
) {
    if state.snapshot.state_error.is_some()
        || matches!(state.right_tab, RightTab::Messages | RightTab::Activity)
    {
        render_right_pane(frame, area, state, theme, out);
    } else {
        render_single_left_panel(frame, area, state.focus, state, theme);
    }
}

// ---------------------------------------------------------------------------
// Shared Styling, Display-Width, & Deterministic Word-Wrap Helpers
// ---------------------------------------------------------------------------

pub(super) fn status_style(status: &str, theme: &Theme) -> Style {
    let lower = status.to_ascii_lowercase();
    if lower.starts_with("active") {
        theme.ok()
    } else if lower.starts_with("pending delete")
        || lower.starts_with("pending_delete")
        || lower.starts_with("frozen")
        || lower.starts_with("quarantined")
        || lower.starts_with("error")
    {
        theme.err()
    } else if lower.starts_with("pending") {
        theme.warn()
    } else {
        theme.dim()
    }
}

pub(crate) fn kv_line(
    label: &'static str,
    value: impl Into<String>,
    value_style: Style,
    theme: &Theme,
) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{label:<14} "), theme.dim()),
        Span::styled(value.into(), value_style),
    ])
}

/// Returns the hanging indent column for wrapped continuation rows of [`kv_line`].
pub(super) fn kv_hanging_indent(label: &str) -> usize {
    display_width(label).max(14).saturating_add(1)
}

/// Abbreviates long hexadecimal identifiers as `<head>…<tail>` after single-line sanitization.
pub(crate) fn abbreviate_hex(hex: &str, head: usize, tail: usize) -> String {
    let clean = sanitize_single_line(hex);
    let chars: Vec<char> = clean.chars().collect();
    if chars.len() <= head.saturating_add(tail).saturating_add(1) {
        return clean;
    }
    let prefix: String = chars[..head].iter().collect();
    let suffix: String = chars[chars.len() - tail..].iter().collect();
    format!("{prefix}…{suffix}")
}

/// Returns the display column width of a formatted timestamp under `time_format`.
pub(super) const fn time_display_width(time_format: Vt100TimeFormat) -> usize {
    match time_format {
        Vt100TimeFormat::H24 => 5, // "HH:MM"
        Vt100TimeFormat::H12 => 8, // "HH:MM AM"
    }
}

/// Returns the fixed-width placeholder for missing timestamps under `time_format`.
pub(super) const fn missing_time_placeholder(time_format: Vt100TimeFormat) -> &'static str {
    match time_format {
        Vt100TimeFormat::H24 => "--:--",
        Vt100TimeFormat::H12 => "--:-- --",
    }
}

/// Formats a Unix timestamp in an explicit `jiff` timezone (`24h` `"HH:MM"` or `12h` `"HH:MM AM"`).
pub(crate) fn format_unix_time_in_tz(
    ts_unix: i64,
    tz: &jiff::tz::TimeZone,
    time_format: Vt100TimeFormat,
) -> String {
    let (hour, minute) = match jiff::Timestamp::from_second(ts_unix) {
        Ok(ts) => {
            let dt = tz.to_datetime(ts);
            (dt.hour(), dt.minute())
        }
        Err(_) => {
            let secs = ts_unix.rem_euclid(86_400);
            ((secs / 3_600) as i8, ((secs % 3_600) / 60) as i8)
        }
    };
    match time_format {
        Vt100TimeFormat::H24 => format!("{hour:02}:{minute:02}"),
        Vt100TimeFormat::H12 => {
            let (h12, meridiem) = match hour {
                0 => (12, "AM"),
                1..=11 => (hour, "AM"),
                12 => (12, "PM"),
                _ => (hour - 12, "PM"),
            };
            format!("{h12:02}:{minute:02} {meridiem}")
        }
    }
}

/// Formats a Unix timestamp according to `vt100.json`'s `timezone` (`local` vs `utc`) and
/// `time_format` (`24h` vs `12h`) settings.
pub(super) fn format_unix_hhmm(
    ts_unix: i64,
    timezone: Vt100Timezone,
    time_format: Vt100TimeFormat,
) -> String {
    let tz = match timezone {
        Vt100Timezone::Utc => jiff::tz::TimeZone::UTC,
        Vt100Timezone::Local => jiff::tz::TimeZone::system(),
    };
    format_unix_time_in_tz(ts_unix, &tz, time_format)
}

/// Returns the terminal display column width of `s` using Ratatui's built-in Unicode width engine.
pub(crate) fn display_width(s: &str) -> usize {
    Span::raw(s).width()
}

/// Returns the terminal display column width of a single Unicode scalar value `ch`.
pub(crate) fn char_display_width(ch: char) -> usize {
    let mut buf = [0u8; 4];
    let s: &str = ch.encode_utf8(&mut buf);
    Span::raw(s).width()
}

/// Truncates `s` so its terminal display width is strictly `<= max_cols`, appending `…` when
/// truncated.
pub(crate) fn truncate_to_width(s: &str, max_cols: usize) -> String {
    if max_cols == 0 {
        return String::new();
    }
    if display_width(s) <= max_cols {
        return s.to_owned();
    }
    if max_cols == 1 {
        return "…".to_owned();
    }
    let budget = max_cols - 1;
    let mut out = String::new();
    let mut used = 0usize;
    for ch in s.chars() {
        let w = char_display_width(ch);
        if used + w > budget {
            break;
        }
        out.push(ch);
        used += w;
    }
    out.push('…');
    out
}

pub(super) fn format_two_col_row(
    left: &str,
    right: &str,
    width: usize,
    left_style: Style,
    right_style: Style,
) -> Line<'static> {
    if width == 0 {
        return Line::from(Vec::new());
    }
    let right_w = display_width(right);
    if right_w == 0 || right_w + 2 >= width {
        let fit = truncate_to_width(left, width);
        let pad = width.saturating_sub(display_width(&fit));
        return Line::from(vec![
            Span::styled(fit, left_style),
            Span::styled(" ".repeat(pad), left_style),
        ])
        .style(left_style);
    }
    let left_budget = width - right_w - 1;
    let left_fit = truncate_to_width(left, left_budget);
    let gap = width.saturating_sub(display_width(&left_fit) + right_w);
    Line::from(vec![
        Span::styled(left_fit, left_style),
        Span::styled(" ".repeat(gap), left_style),
        Span::styled(right.to_owned(), right_style),
    ])
    .style(left_style)
}

enum WrapToken {
    Word(Vec<(char, Style)>),
    Space(Vec<(char, Style)>),
}

fn is_wrappable_space(ch: char) -> bool {
    ch.is_whitespace() && ch != '\u{00A0}'
}

fn flush_styled_row(
    rows: &mut Vec<Line<'static>>,
    current: &mut Vec<(char, Style)>,
    current_w: &mut usize,
    line_style: Style,
    alignment: Option<Alignment>,
) {
    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut run = String::new();
    let mut run_style: Option<Style> = None;

    for (ch, style) in current.drain(..) {
        match run_style {
            Some(prev) if prev == style => run.push(ch),
            Some(prev) => {
                spans.push(Span::styled(std::mem::take(&mut run), prev));
                run.push(ch);
                run_style = Some(style);
            }
            None => {
                run.push(ch);
                run_style = Some(style);
            }
        }
    }
    if let Some(style) = run_style {
        spans.push(Span::styled(run, style));
    }

    let mut line = Line::from(spans).style(line_style);
    if let Some(align) = alignment {
        line = line.alignment(align);
    }
    rows.push(line);
    *current_w = 0;
}

/// Deterministically word-wraps a single [`Line`] to at most `width` terminal display columns,
/// prepending `hanging_indent` spaces to wrapped continuation rows (`>= 1`).
///
/// The hanging indent is clamped so `width.saturating_sub(indent) >= 16` (falling back to `0`
/// when `width < 28`). Preserves per-character [`Style`], line alignment, and leading indentation
/// on the first visual row so wrapped rows render 1:1 with `Paragraph::new(...)` (without `.wrap`).
pub(crate) fn wrap_line_with_hanging_indent(
    line: Line<'static>,
    width: usize,
    hanging_indent: usize,
) -> Vec<Line<'static>> {
    let max_w = width.max(1);
    if line.spans.is_empty() || line.width() <= max_w {
        return vec![line];
    }

    let indent = if max_w < 28 {
        0
    } else {
        hanging_indent.min(max_w.saturating_sub(16))
    };

    let line_style = line.style;
    let alignment = line.alignment;
    let mut tokens: Vec<WrapToken> = Vec::new();
    for span in line.spans {
        let style = span.style;
        for ch in span.content.chars() {
            let is_sp = is_wrappable_space(ch);
            match (tokens.last_mut(), is_sp) {
                (Some(WrapToken::Space(buf)), true) | (Some(WrapToken::Word(buf)), false) => {
                    buf.push((ch, style));
                }
                (_, true) => tokens.push(WrapToken::Space(vec![(ch, style)])),
                (_, false) => tokens.push(WrapToken::Word(vec![(ch, style)])),
            }
        }
    }

    let mut rows: Vec<Line<'static>> = Vec::new();
    let mut current: Vec<(char, Style)> = Vec::new();
    let mut current_w: usize = 0;
    let mut pending_space: Vec<(char, Style)> = Vec::new();
    let mut pending_space_w: usize = 0;

    let start_continuation_indent =
        |rows: &[Line<'static>], current: &mut Vec<(char, Style)>, current_w: &mut usize| {
            if !rows.is_empty() && current.is_empty() && indent > 0 {
                current.extend(std::iter::repeat_n((' ', line_style), indent));
                *current_w = indent;
            }
        };

    for token in tokens {
        match token {
            WrapToken::Space(chars) => {
                if current.is_empty() && rows.is_empty() {
                    // Preserve leading indentation on the first visual row.
                    for (ch, st) in chars {
                        let cw = char_display_width(ch);
                        if !current.is_empty() && current_w + cw > max_w {
                            flush_styled_row(
                                &mut rows,
                                &mut current,
                                &mut current_w,
                                line_style,
                                alignment,
                            );
                        }
                        current.push((ch, st));
                        current_w += cw;
                    }
                } else {
                    for (ch, st) in chars {
                        pending_space_w += char_display_width(ch);
                        pending_space.push((ch, st));
                    }
                }
            }
            WrapToken::Word(word) => {
                let word_w: usize = word.iter().map(|(ch, _)| char_display_width(*ch)).sum();

                if !current.is_empty() && current_w + pending_space_w + word_w <= max_w {
                    current.append(&mut pending_space);
                    current_w += pending_space_w;
                    pending_space_w = 0;
                    current.extend(word);
                    current_w += word_w;
                    continue;
                }

                if !current.is_empty() {
                    // Drop inter-word whitespace at wrap boundary and start a fresh visual row.
                    pending_space.clear();
                    pending_space_w = 0;
                    flush_styled_row(
                        &mut rows,
                        &mut current,
                        &mut current_w,
                        line_style,
                        alignment,
                    );
                } else {
                    pending_space.clear();
                    pending_space_w = 0;
                }

                start_continuation_indent(&rows, &mut current, &mut current_w);
                let row_budget = max_w.saturating_sub(current_w);

                if word_w <= row_budget {
                    current.extend(word);
                    current_w += word_w;
                } else {
                    for (ch, st) in word {
                        let cw = char_display_width(ch);
                        let min_content_w = if rows.is_empty() { 0 } else { indent };
                        if current_w > min_content_w && current_w + cw > max_w {
                            flush_styled_row(
                                &mut rows,
                                &mut current,
                                &mut current_w,
                                line_style,
                                alignment,
                            );
                            start_continuation_indent(&rows, &mut current, &mut current_w);
                        }
                        current.push((ch, st));
                        current_w += cw;
                    }
                }
            }
        }
    }

    if !current.is_empty() || rows.is_empty() {
        flush_styled_row(
            &mut rows,
            &mut current,
            &mut current_w,
            line_style,
            alignment,
        );
    }

    rows
}

/// Deterministically word-wraps a single [`Line`] to at most `width` terminal display columns.
///
/// Preserves per-character [`Style`], line alignment, and leading indentation on the first visual
/// row, breaking words wider than `width` by terminal display column width so the resulting rows
/// render 1:1 with `Paragraph::new(...)` (without `.wrap(...)`).
pub(crate) fn wrap_line_to_width(line: Line<'static>, width: usize) -> Vec<Line<'static>> {
    wrap_line_with_hanging_indent(line, width, 0)
}

/// Deterministically word-wraps `(line, hanging_indent)` pairs to `width` display columns,
/// returning both the flattened wrapped rows and `line_starts[i]` (the exact visual row index
/// where logical line `i` starts).
pub(crate) fn wrap_annotated_lines_with_offsets(
    lines: Vec<(Line<'static>, usize)>,
    width: usize,
) -> (Vec<Line<'static>>, Vec<usize>) {
    let mut wrapped = Vec::with_capacity(lines.len());
    let mut line_starts = Vec::with_capacity(lines.len());
    for (line, indent) in lines {
        line_starts.push(wrapped.len());
        wrapped.extend(wrap_line_with_hanging_indent(line, width, indent));
    }
    (wrapped, line_starts)
}
