//! Pure DEC VT100 4-region layout renderer for `hogman vt100`.
//!
//! Layout:
//! - Top status bar (1–2 lines): pen name, lifecycle status, daemon/proxy status, member count,
//!   server count, share count, pending approvals count, and reserved `Msgs: —` slot for PR 2.
//! - Middle area:
//!   - Wide (`width >= 64`): Left rail (~30%, clamped 24..=36 cols) split vertically into
//!     **Members & Devices** and **Servers & Shares**; Main pane with optional **Active Door**
//!     banner above the scrollable output log.
//!   - Narrow (`width < 64`): Stacked compact layout skipping the left rail cleanly.
//! - Bottom prompt bar: `hogman> ` (or confirmation prompt label) with visible cursor plus a
//!   1-line keybinding footer.
//!
//! Security invariant: EVERY dynamic/untrusted string passes through [`sanitize_single_line`]
//! before being placed in a [`Span`] or [`Line`].

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Position, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};

use crate::admin_ui::{AdminPenView, AdminShareView};

use super::sanitize::sanitize_single_line;
use super::state::{ActiveDoorView, LogLevel, PendingConfirmation, TuiState};
use super::theme::Theme;

/// Minimum terminal width before switching from wide 2-column to stacked compact layout.
pub const WIDE_LAYOUT_MIN_WIDTH: u16 = 64;

/// Renders the entire `hogman vt100` frame purely from `state` and `theme`.
pub fn render(frame: &mut Frame<'_>, state: &TuiState, theme: &Theme) {
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return;
    }

    frame.render_widget(Clear, area);
    frame.render_widget(Block::default().style(theme.base()), area);

    let status_height: u16 = if area.height >= 12 {
        3
    } else if area.height >= 10 {
        2
    } else {
        1
    };
    let prompt_height: u16 = if area.height >= 6 { 2 } else { 1 };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(status_height),
            Constraint::Min(0),
            Constraint::Length(prompt_height),
        ])
        .split(area);

    render_status_bar(frame, chunks[0], state, theme);
    if chunks[1].height > 0 && chunks[1].width > 0 {
        render_middle(frame, chunks[1], state, theme);
    }
    render_prompt_bar(frame, chunks[2], state, theme);
}

fn render_status_bar(frame: &mut Frame<'_>, area: Rect, state: &TuiState, theme: &Theme) {
    let pen_view = state.active_pen_view();
    let pen_name = pen_view
        .map(|p| sanitize_single_line(&p.pen_name))
        .or_else(|| state.active_pen.as_deref().map(sanitize_single_line))
        .unwrap_or_else(|| "(no pen)".to_owned());
    let pen_status = pen_view
        .map(|p| sanitize_single_line(&p.status))
        .unwrap_or_else(|| "none".to_owned());

    let daemon_badge = match (
        state.snapshot.daemon_running,
        pen_view.and_then(|p| p.proxy_port),
    ) {
        (true, Some(port)) => format!("daemon:up :{port}"),
        (true, None) => "daemon:up".to_owned(),
        (false, _) => "daemon:down".to_owned(),
    };

    let (member_count, server_count, share_count) = match pen_view {
        Some(p) => {
            let servers = p.members.iter().filter(|m| m.is_host).count();
            let total_devices = p.members.len();
            (total_devices, servers, p.shares.len())
        }
        None => (0, 0, 0),
    };
    let pending_count = state.snapshot.pending_approvals.len();

    let line1 = Line::from(vec![
        Span::styled(" HÖGMAN VT100 ", theme.bar()),
        Span::styled(" ", theme.base()),
        Span::styled(pen_name, theme.title()),
        Span::styled(" ", theme.base()),
        Span::styled(format!("[{pen_status}]"), status_style(&pen_status, theme)),
        Span::styled("  ", theme.base()),
        Span::styled(
            daemon_badge,
            if state.snapshot.daemon_running {
                theme.ok()
            } else {
                theme.warn()
            },
        ),
    ]);

    let mut lines = vec![line1];
    if area.height >= 2 {
        lines.push(build_pen_switcher_line(area.width, state, theme));
    }
    if area.height >= 3 {
        let mut line3_spans = vec![Span::styled(
            format!(
                " Devices:{member_count}  Servers:{server_count}  Shares:{share_count}  Pending:{pending_count}  Msgs: —"
            ),
            theme.dim(),
        )];
        if let Some(ref warn_msg) = state.snapshot.pending_approvals_warning {
            let clean = sanitize_single_line(warn_msg);
            line3_spans.push(Span::styled(format!("  [warn: {clean}]"), theme.warn()));
        }
        lines.push(Line::from(line3_spans));
    }

    let para = Paragraph::new(lines).style(theme.base());
    frame.render_widget(para, area);
}

fn build_pen_switcher_line<'a>(width: u16, state: &TuiState, theme: &Theme) -> Line<'a> {
    let max_cols = usize::from(width);
    if max_cols == 0 {
        return Line::from(Vec::new());
    }
    let pens = &state.snapshot.dashboard.pens;
    if pens.is_empty() {
        return Line::from(vec![Span::styled(" Pens: (none)", theme.dim())]);
    }

    let mut spans: Vec<Span<'a>> = vec![Span::styled(" ", theme.base())];
    let mut used_cols: usize = 1;

    for (idx, pen) in pens.iter().enumerate() {
        let is_active = state.active_pen.as_deref() == Some(pen.pen_slug.as_str());
        let slug = sanitize_single_line(&pen.pen_slug);
        let pending = state
            .snapshot
            .pending_approvals_by_pen
            .get(&pen.pen_slug)
            .copied()
            .unwrap_or(if is_active {
                state.snapshot.pending_approvals.len()
            } else {
                0
            });

        let sep = if idx == 0 { "" } else { "  " };
        let badge = if pending > 0 {
            format!(" ({pending})")
        } else {
            String::new()
        };
        let label = format!("[{}:{slug}", idx + 1);
        let full_len = sep.chars().count() + label.chars().count() + badge.chars().count() + 1;

        if idx > 0 && used_cols.saturating_add(full_len) > max_cols {
            if used_cols.saturating_add(2) <= max_cols {
                spans.push(Span::styled(" …", theme.dim()));
            }
            break;
        }

        if !sep.is_empty() {
            spans.push(Span::styled(sep.to_owned(), theme.base()));
            used_cols = used_cols.saturating_add(sep.chars().count());
        }

        let chip_style = if is_active { theme.bar() } else { theme.dim() };
        let badge_style = if pending > 0 {
            theme.warn()
        } else {
            chip_style
        };

        spans.push(Span::styled(label, chip_style));
        if !badge.is_empty() {
            spans.push(Span::styled(badge, badge_style));
        }
        spans.push(Span::styled("]".to_owned(), chip_style));
        used_cols = used_cols.saturating_add(full_len.saturating_sub(sep.chars().count()));
    }

    Line::from(spans)
}

fn status_style(status: &str, theme: &Theme) -> ratatui::style::Style {
    let lower = status.to_ascii_lowercase();
    if lower.starts_with("active") {
        theme.ok()
    } else if lower.starts_with("pending") {
        theme.warn()
    } else if lower.starts_with("frozen") || lower.starts_with("quarantined") {
        theme.err()
    } else {
        theme.dim()
    }
}

fn render_middle(frame: &mut Frame<'_>, area: Rect, state: &TuiState, theme: &Theme) {
    if area.width >= WIDE_LAYOUT_MIN_WIDTH {
        let rail_width = ((u32::from(area.width) * 30) / 100).clamp(24, 36) as u16;
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(rail_width), Constraint::Min(10)])
            .split(area);
        render_left_rail(frame, cols[0], state.active_pen_view(), theme);
        render_main_pane(frame, cols[1], state, theme);
    } else {
        render_main_pane(frame, area, state, theme);
    }
}

fn render_left_rail(frame: &mut Frame<'_>, area: Rect, pen: Option<&AdminPenView>, theme: &Theme) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    render_members_pane(frame, rows[0], pen, theme);
    render_shares_pane(frame, rows[1], pen, theme);
}

fn render_members_pane(
    frame: &mut Frame<'_>,
    area: Rect,
    pen: Option<&AdminPenView>,
    theme: &Theme,
) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.border())
        .title(Span::styled(" Members & Devices ", theme.title()))
        .style(theme.base());
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let mut lines = Vec::new();
    match pen {
        Some(p) if !p.members.is_empty() => {
            for m in &p.members {
                let handle = sanitize_single_line(&m.handle);
                let device = sanitize_single_line(&m.device_name);
                let (tag, tag_style) = if m.is_host {
                    ("[SRV]", theme.bright())
                } else {
                    ("[DEV]", theme.dim())
                };
                lines.push(Line::from(vec![
                    Span::styled(tag, tag_style),
                    Span::styled(format!(" {handle}"), theme.base()),
                ]));
                lines.push(Line::from(Span::styled(
                    format!("      {device}"),
                    theme.dim(),
                )));
            }
        }
        Some(_) => {
            lines.push(Line::from(Span::styled("(no active members)", theme.dim())));
        }
        None => {
            lines.push(Line::from(Span::styled("(no pen selected)", theme.dim())));
        }
    }

    let para = Paragraph::new(lines)
        .style(theme.base())
        .wrap(Wrap { trim: false });
    frame.render_widget(para, inner);
}

fn render_shares_pane(
    frame: &mut Frame<'_>,
    area: Rect,
    pen: Option<&AdminPenView>,
    theme: &Theme,
) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.border())
        .title(Span::styled(" Servers & Shares ", theme.title()))
        .style(theme.base());
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let mut lines = Vec::new();
    match pen {
        Some(p) if !p.shares.is_empty() => {
            for share in &p.shares {
                let name = sanitize_single_line(&share.display_name);
                let slug = sanitize_single_line(&share.share_slug);
                let (badge, badge_style) = share_status_badge(share, theme);
                lines.push(Line::from(vec![
                    Span::styled(badge, badge_style),
                    Span::styled(format!(" {slug}"), theme.base()),
                ]));
                if !name.is_empty() && name != slug {
                    lines.push(Line::from(Span::styled(
                        format!("      {name}"),
                        theme.dim(),
                    )));
                }
            }
        }
        Some(_) => {
            lines.push(Line::from(Span::styled("(no shares)", theme.dim())));
        }
        None => {
            lines.push(Line::from(Span::styled("(no pen selected)", theme.dim())));
        }
    }

    let para = Paragraph::new(lines)
        .style(theme.base())
        .wrap(Wrap { trim: false });
    frame.render_widget(para, inner);
}

fn share_status_badge(
    share: &AdminShareView,
    theme: &Theme,
) -> (&'static str, ratatui::style::Style) {
    match share.cert_status.as_deref() {
        Some(raw) => {
            let lower = raw.to_ascii_lowercase();
            if lower.contains("ready") || lower.contains("valid") || lower.contains("active") {
                ("[TLS]", theme.ok())
            } else if lower.contains("mint") || lower.contains("pending") || lower.contains("wait")
            {
                ("[MNT]", theme.warn())
            } else if lower.contains("err") || lower.contains("fail") || lower.contains("limit") {
                ("[ERR]", theme.err())
            } else {
                ("[WEB]", theme.base())
            }
        }
        None => ("[---]", theme.dim()),
    }
}

fn render_main_pane(frame: &mut Frame<'_>, area: Rect, state: &TuiState, theme: &Theme) {
    if let Some(ref door) = state.active_door {
        let banner_height: u16 = if door.pending_sas.is_some() { 5 } else { 3 };
        let capped_banner = banner_height.min(area.height);
        let parts = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(capped_banner), Constraint::Min(0)])
            .split(area);
        render_door_banner(frame, parts[0], door, theme);
        if parts[1].height > 0 {
            render_log_pane(frame, parts[1], state, theme);
        }
    } else {
        render_log_pane(frame, area, state, theme);
    }
}

fn render_door_banner(frame: &mut Frame<'_>, area: Rect, door: &ActiveDoorView, theme: &Theme) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.border_focus())
        .title(Span::styled(" Active Timed Door ", theme.banner()))
        .style(theme.banner());
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let code = sanitize_single_line(&door.door_code);
    let pen = sanitize_single_line(&door.pen_slug);
    let role = sanitize_single_line(&door.role_label);
    let expires = sanitize_single_line(&door.expires_label);

    let mut lines = vec![Line::from(Span::styled(
        format!(
            "Code: {code}  Pen: {pen}  Role: {role}  Knocks: {}/{}  {expires}",
            door.knocks_count, door.max_knocks
        ),
        theme.banner(),
    ))];

    if let Some(ref knock) = door.pending_sas {
        let handle = sanitize_single_line(&knock.handle);
        let dev = sanitize_single_line(&knock.device_name);
        let sas = sanitize_single_line(&knock.sas_code);
        lines.push(Line::from(Span::styled(
            format!(
                "SAS VERIFY [{sas}] — {handle} / {dev} (type last 3 SAS digits to approve; n/Enter cancels)"
            ),
            theme.warn(),
        )));
        if let Some(ref warning) = knock.warning {
            lines.push(Line::from(Span::styled(
                sanitize_single_line(warning),
                theme.err(),
            )));
        }
    }

    let para = Paragraph::new(lines)
        .style(theme.banner())
        .wrap(Wrap { trim: false });
    frame.render_widget(para, inner);
}

fn render_log_pane(frame: &mut Frame<'_>, area: Rect, state: &TuiState, theme: &Theme) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.border_focus())
        .title(Span::styled(" Console ", theme.title()))
        .style(theme.base());
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let mut lines = Vec::with_capacity(state.log_lines.len().max(1));
    if state.log_lines.is_empty() {
        lines.push(Line::from(Span::styled(
            "Ready. Type /help for commands.",
            theme.dim(),
        )));
    } else {
        for entry in &state.log_lines {
            let clean = sanitize_single_line(&entry.text);
            let style = match entry.level {
                LogLevel::Info => theme.base(),
                LogLevel::Ok => theme.ok(),
                LogLevel::Warn => theme.warn(),
                LogLevel::Error => theme.err(),
                LogLevel::Command => theme.bright(),
            };
            lines.push(Line::from(Span::styled(clean, style)));
        }
    }

    let wrap_width = usize::from(inner.width).max(1);
    let total_rows: usize = lines
        .iter()
        .map(|l| l.width().max(1).div_ceil(wrap_width))
        .sum();
    let para = Paragraph::new(lines)
        .style(theme.base())
        .wrap(Wrap { trim: false });
    let visible_rows = usize::from(inner.height);
    let max_scroll = total_rows.saturating_sub(visible_rows);
    let top_row = max_scroll.saturating_sub(state.scroll_offset);
    let scroll_y = u16::try_from(top_row).unwrap_or(u16::MAX);

    frame.render_widget(para.scroll((scroll_y, 0)), inner);
}

fn render_prompt_bar(frame: &mut Frame<'_>, area: Rect, state: &TuiState, theme: &Theme) {
    if area.width == 0 || area.height == 0 {
        return;
    }

    let (prompt_label, prompt_style) = match state.pending_confirm.as_ref() {
        Some(PendingConfirmation::Approve {
            require_server_word: true,
            ..
        }) => ("type SERVER> ", theme.err()),
        Some(PendingConfirmation::Approve {
            require_server_word: false,
            ..
        }) => ("approve [y/N]> ", theme.warn()),
        Some(PendingConfirmation::Kick { .. }) => ("kick [KICK/y/N]> ", theme.err()),
        Some(PendingConfirmation::DoorKnock { .. }) => {
            ("door [last 3 SAS / n=cancel]> ", theme.warn())
        }
        None => ("hogman> ", theme.bright()),
    };

    let clean_input = sanitize_single_line(&state.input);
    let prompt_width = prompt_label.chars().count();
    let avail = usize::from(area.width).saturating_sub(prompt_width + 1);
    let cursor_chars = state.input[..state.cursor.min(state.input.len())]
        .chars()
        .count();
    let display_chars: Vec<char> = clean_input.chars().collect();
    let scroll_x = if avail == 0 {
        0
    } else {
        cursor_chars.saturating_sub(avail.saturating_sub(1))
    };
    let visible_input: String = display_chars.iter().skip(scroll_x).take(avail).collect();

    let input_line = Line::from(vec![
        Span::styled(prompt_label, prompt_style),
        Span::styled(visible_input, theme.base()),
    ]);

    let mut lines = vec![input_line];
    if area.height >= 2 {
        lines.push(Line::from(Span::styled(
            "Tab/Alt+1-9: pen | PgUp/PgDn: scroll | Ctrl-C: quit | /help",
            theme.dim(),
        )));
    }

    let para = Paragraph::new(lines).style(theme.base());
    frame.render_widget(para, area);

    let cursor_col = prompt_width.saturating_add(cursor_chars.saturating_sub(scroll_x));
    let max_x = area.x.saturating_add(area.width.saturating_sub(1));
    let cx = area
        .x
        .saturating_add(u16::try_from(cursor_col).unwrap_or(u16::MAX))
        .min(max_x);
    frame.set_cursor_position(Position::new(cx, area.y));
}
