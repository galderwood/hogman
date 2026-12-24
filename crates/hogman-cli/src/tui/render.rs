//! Terminal-first DEC VT100 layout renderer for `hogman vt100` (`#4906`, `#4904`).
//!
//! Layout:
//! - Top bar (2 lines max, no epoch/seq clutter):
//!   - Line 1: `[HÖGMAN VT100] <pen> [<status>] <N> servers · <M> shares` (+ quiet `<K> pending`
//!     badge only when `is_owner && K > 0`).
//!   - Line 2: Pen switcher tabs (`[1:alpha]  [2:ops (1)]`).
//! - Middle area:
//!   - Wide (`width >= 64`): Slim left rail split into **Messages** (minimal PR 2 placeholder) and
//!     **Running** (active shares with full validated `https://<fqdn>` link + post-draw OSC 8
//!     when it fits un-truncated); Main **Terminal** pane with optional active Timed Door banner.
//!   - Narrow (`width < 64`): Main **Terminal** pane only.
//! - On-demand **Admin** overlay (`Ctrl-A` / `/admin`) showing Members & Devices, Servers &
//!   Shares, and (owner-only) Pending Approvals without 6-digit verify codes.
//! - Bottom prompt bar: `hogman> ` (or confirmation label) + always-visible command/key hint bar.
//!
//! Security invariants:
//! - EVERY dynamic/untrusted string passes through [`sanitize_single_line`] before entering a
//!   [`Span`] or [`Line`].
//! - No `\x1b` byte is ever written into Ratatui `Buffer` cells. Post-draw OSC 8 links are
//!   returned strictly in [`RenderOutput::links`], only when un-truncated and not occluded by the
//!   admin overlay.

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Position, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};

use crate::daemon::{AdminPenView, AdminShareView};

use super::osc8::{Osc8Link, build_validated_share_https_url};
use super::pobox_door::format_remaining_ttl;
use super::sanitize::sanitize_single_line;
use super::state::{
    ActiveDoorView, AdminOverlayEntry, AdminOverlaySection, LogLevel, PendingConfirmation,
    PersistedDoorBanner, TuiState, build_admin_overlay_entries,
};
use super::theme::Theme;

/// Minimum terminal width before switching from wide 2-column to stacked compact layout.
pub const WIDE_LAYOUT_MIN_WIDTH: u16 = 64;

/// Interactive click target recorded during rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HitTarget {
    /// Pen tab chip in row 2 of the top bar, keyed by stable pen slug.
    PenTab { rect: Rect, pen_slug: String },
    /// Selectable row inside the `Ctrl-A` / `/admin` overlay, keyed by stable entry key.
    AdminOverlayRow { rect: Rect, key: String },
}

/// Side-channel links, hit targets, and cursor geometry produced by [`render_with_output`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RenderOutput {
    pub links: Vec<Osc8Link>,
    pub hit_targets: Vec<HitTarget>,
    pub overlay_rect: Option<Rect>,
    pub cursor_pos: Option<Position>,
}

/// Renders the entire `hogman vt100` frame purely from `state` and `theme`.
pub fn render(frame: &mut Frame<'_>, state: &TuiState, theme: &Theme) {
    let _ = render_with_output(frame, state, theme);
}

/// Renders the frame and returns post-draw OSC 8 links, mouse hit targets, and cursor position.
pub fn render_with_output(frame: &mut Frame<'_>, state: &TuiState, theme: &Theme) -> RenderOutput {
    let mut out = RenderOutput::default();
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return out;
    }

    frame.render_widget(Clear, area);
    frame.render_widget(Block::default().style(theme.base()), area);

    let top_height: u16 = if area.height >= 8 { 2 } else { 1 };
    let prompt_height: u16 = if area.height >= 6 { 2 } else { 1 };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(top_height),
            Constraint::Min(0),
            Constraint::Length(prompt_height),
        ])
        .split(area);

    render_top_bar(frame, chunks[0], state, theme, &mut out);
    if chunks[1].height > 0 && chunks[1].width > 0 {
        render_middle(frame, chunks[1], state, theme, &mut out);
    }
    render_prompt_bar(frame, chunks[2], state, theme, &mut out);

    if state.admin_overlay_open && area.width >= 20 && area.height >= 8 {
        let popup = compute_overlay_rect(area);
        out.overlay_rect = Some(popup);
        // Drop any post-draw OSC 8 link occluded by the overlay so hyperlinks never bleed through.
        out.links.retain(|link| !link_intersects_rect(link, popup));
        render_admin_overlay(frame, popup, state, theme, &mut out);
        // Hide cursor while the modal overlay is open.
        out.cursor_pos = None;
    }

    if let Some(pos) = out.cursor_pos {
        frame.set_cursor_position(pos);
    }
    out
}

fn link_intersects_rect(link: &Osc8Link, rect: Rect) -> bool {
    if link.y < rect.y || link.y >= rect.bottom() {
        return false;
    }
    let link_w = u16::try_from(link.label.chars().count()).unwrap_or(u16::MAX);
    let link_end = link.x.saturating_add(link_w);
    link.x < rect.right() && link_end > rect.x
}

fn render_top_bar(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &TuiState,
    theme: &Theme,
    out: &mut RenderOutput,
) {
    let pen_view = state.active_pen_view();
    let has_state_error = state.snapshot.state_error.is_some();
    let mut line1_spans = if pen_view.is_none() && has_state_error {
        vec![
            Span::styled("[HÖGMAN VT100]", theme.bar()),
            Span::styled(" ", theme.base()),
            Span::styled("STATE ERROR", theme.err()),
            Span::styled(" ", theme.base()),
            Span::styled("[error]", theme.err()),
            Span::styled(" — run /doctor or `hogman doctor`", theme.err()),
        ]
    } else {
        let pen_label = pen_view
            .map(|p| sanitize_single_line(&p.pen_name))
            .or_else(|| state.active_pen.as_deref().map(sanitize_single_line))
            .unwrap_or_else(|| "(no pen)".to_owned());
        let pen_status = pen_view
            .map(|p| sanitize_single_line(&p.status))
            .or_else(|| {
                state
                    .active_pen_status()
                    .map(|s| sanitize_single_line(&s.status))
            })
            .unwrap_or_else(|| "none".to_owned());

        let (server_count, share_count) = match pen_view {
            Some(p) => {
                let servers = p.members.iter().filter(|m| m.is_host).count();
                (servers, p.shares.len())
            }
            None => (0, 0),
        };
        let servers_word = if server_count == 1 {
            "server"
        } else {
            "servers"
        };
        let shares_word = if share_count == 1 { "share" } else { "shares" };

        vec![
            Span::styled("[HÖGMAN VT100]", theme.bar()),
            Span::styled(" ", theme.base()),
            Span::styled(pen_label, theme.title()),
            Span::styled(" ", theme.base()),
            Span::styled(format!("[{pen_status}]"), status_style(&pen_status, theme)),
            Span::styled(
                format!(" {server_count} {servers_word} · {share_count} {shares_word}"),
                theme.dim(),
            ),
        ]
    };

    let is_owner = state.is_active_pen_owner();
    let pending_count = state
        .active_pen
        .as_deref()
        .and_then(|slug| state.snapshot.pending_approvals_by_pen.get(slug))
        .copied()
        .unwrap_or(0);
    if is_owner && pending_count > 0 {
        line1_spans.push(Span::styled(
            format!(" · {pending_count} pending"),
            theme.warn(),
        ));
    }
    let self_revoke_count = state
        .active_pen_status()
        .map_or(0, |s| s.self_revokes_since_gmk_rotation);
    if is_owner && self_revoke_count > 0 {
        line1_spans.push(Span::styled(
            format!(" · {self_revoke_count} left (GMK unrotated)"),
            theme.warn(),
        ));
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
        line1_spans.push(Span::styled(" ", theme.base()));
        line1_spans.push(Span::styled(format!("[DOOR OPEN · {rem}]"), theme.banner()));
    }

    let mut lines = vec![Line::from(line1_spans)];
    if area.height >= 2 {
        let tabs_y = area.y.saturating_add(1);
        lines.push(build_pen_switcher_line(
            area.x,
            tabs_y,
            area.width,
            state,
            theme,
            &mut out.hit_targets,
        ));
    }

    let para = Paragraph::new(lines).style(theme.base());
    frame.render_widget(para, area);
}

fn build_pen_switcher_line<'a>(
    base_x: u16,
    y: u16,
    width: u16,
    state: &TuiState,
    theme: &Theme,
    hit_targets: &mut Vec<HitTarget>,
) -> Line<'a> {
    let max_cols = usize::from(width);
    if max_cols == 0 {
        return Line::from(Vec::new());
    }
    let pens = &state.snapshot.dashboard.pens;
    if pens.is_empty() {
        if state.snapshot.state_error.is_some() {
            return Line::from(vec![Span::styled(
                " Local state unreadable — run /doctor or `hogman doctor`",
                theme.err(),
            )]);
        }
        return Line::from(vec![Span::styled(" Pens: (none)", theme.dim())]);
    }

    let mut spans: Vec<Span<'a>> = vec![Span::styled(" ", theme.base())];
    let mut used_cols: usize = 1;

    for (idx, pen) in pens.iter().enumerate() {
        let is_active = state.active_pen.as_deref() == Some(pen.pen_slug.as_str());
        let slug = sanitize_single_line(&pen.pen_slug);
        let show_pending = state.is_pen_owner(&pen.pen_slug);
        let pending = if show_pending {
            state
                .snapshot
                .pending_approvals_by_pen
                .get(&pen.pen_slug)
                .copied()
                .unwrap_or(0)
        } else {
            0
        };

        let sep = if idx == 0 { "" } else { "  " };
        let badge = if pending > 0 {
            format!(" ({pending})")
        } else {
            String::new()
        };
        let label = format!("[{}:{slug}", idx + 1);
        let chip_cols = label.chars().count() + badge.chars().count() + 1;
        let full_len = sep.chars().count() + chip_cols;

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

        let chip_x = base_x.saturating_add(u16::try_from(used_cols).unwrap_or(u16::MAX));
        let chip_w = u16::try_from(chip_cols).unwrap_or(u16::MAX);
        hit_targets.push(HitTarget::PenTab {
            rect: Rect::new(chip_x, y, chip_w, 1),
            pen_slug: pen.pen_slug.clone(),
        });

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
        used_cols = used_cols.saturating_add(chip_cols);
    }

    Line::from(spans)
}

fn status_style(status: &str, theme: &Theme) -> Style {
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

fn render_middle(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &TuiState,
    theme: &Theme,
    out: &mut RenderOutput,
) {
    if area.width >= WIDE_LAYOUT_MIN_WIDTH {
        let rail_width = ((u32::from(area.width) * 30) / 100).clamp(24, 46) as u16;
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(rail_width), Constraint::Min(10)])
            .split(area);
        render_left_rail(
            frame,
            cols[0],
            state.active_pen_view(),
            state.snapshot.state_error.is_some(),
            theme,
            out,
        );
        render_main_pane(frame, cols[1], state, theme);
    } else {
        render_main_pane(frame, area, state, theme);
    }
}

fn render_left_rail(
    frame: &mut Frame<'_>,
    area: Rect,
    pen: Option<&AdminPenView>,
    has_state_error: bool,
    theme: &Theme,
    out: &mut RenderOutput,
) {
    let rows = if area.height >= 12 {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(4), Constraint::Min(4)])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
            .split(area)
    };

    render_messages_pane(frame, rows[0], theme);
    render_running_pane(frame, rows[1], pen, has_state_error, theme, out);
}

fn render_messages_pane(frame: &mut Frame<'_>, area: Rect, theme: &Theme) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.border())
        .title(Span::styled(" Messages ", theme.title()))
        .style(theme.base());
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let mut lines = vec![Line::from(Span::styled("No messages yet", theme.dim()))];
    if inner.height >= 2 {
        lines.push(Line::from(Span::styled(
            "Use hogman msg / shout",
            theme.dim(),
        )));
    }
    let para = Paragraph::new(lines)
        .style(theme.base())
        .wrap(Wrap { trim: false });
    frame.render_widget(para, inner);
}

fn render_running_pane(
    frame: &mut Frame<'_>,
    area: Rect,
    pen: Option<&AdminPenView>,
    has_state_error: bool,
    theme: &Theme,
    out: &mut RenderOutput,
) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.border())
        .title(Span::styled(" Running ", theme.title()))
        .style(theme.base());
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let mut lines = Vec::new();
    match pen {
        Some(p) if !p.shares.is_empty() => {
            let max_width = usize::from(inner.width);
            let mut row_offset: u16 = 0;
            for share in &p.shares {
                if row_offset >= inner.height {
                    break;
                }
                let slug = sanitize_single_line(&share.share_slug);
                let (badge, badge_style) = share_status_badge(share, theme);
                lines.push(Line::from(vec![
                    Span::styled(badge, badge_style),
                    Span::styled(format!(" {slug}"), theme.base()),
                ]));
                row_offset = row_offset.saturating_add(1);

                // Emit the full validated https://<fqdn> link + post-draw OSC 8 only when it fits
                // completely un-truncated on its own row inside `inner`.
                if row_offset < inner.height
                    && let Some(url) = build_validated_share_https_url(&share.fqdn)
                    && url.len() <= max_width
                {
                    let link_style = theme.ok().add_modifier(Modifier::UNDERLINED);
                    let link_y = inner.y.saturating_add(row_offset);
                    lines.push(Line::from(Span::styled(url.clone(), link_style)));
                    out.links.push(Osc8Link {
                        x: inner.x,
                        y: link_y,
                        label: url.clone(),
                        url,
                        style: link_style,
                    });
                    row_offset = row_offset.saturating_add(1);
                }
            }
        }
        Some(_) => {
            lines.push(Line::from(Span::styled("No active shares", theme.dim())));
        }
        None if has_state_error => {
            lines.push(Line::from(Span::styled("State unavailable", theme.err())));
            lines.push(Line::from(Span::styled("See error banner", theme.err())));
        }
        None => {
            lines.push(Line::from(Span::styled("(no pen selected)", theme.dim())));
        }
    }

    let para = Paragraph::new(lines).style(theme.base());
    frame.render_widget(para, inner);
}

fn share_status_badge(share: &AdminShareView, theme: &Theme) -> (&'static str, Style) {
    match share.cert_status.as_deref() {
        Some(raw) => {
            let lower = raw.to_ascii_lowercase();
            if lower.contains("tcp") {
                ("[TCP]", theme.bright())
            } else if lower.contains("udp") {
                ("[UDP]", theme.bright())
            } else if lower.contains("ready") || lower.contains("valid") || lower.contains("active")
            {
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
    let mut remaining = area;

    if let Some(ref err) = state.snapshot.state_error {
        let banner_height = 4u16.min(remaining.height);
        let parts = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(banner_height), Constraint::Min(0)])
            .split(remaining);
        render_state_error_banner(frame, parts[0], err, theme);
        remaining = parts[1];
    } else if !state.snapshot.snapshot_warnings.is_empty() {
        let banner_height = 3u16.min(remaining.height);
        let parts = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(banner_height), Constraint::Min(0)])
            .split(remaining);
        render_warnings_banner(frame, parts[0], &state.snapshot.snapshot_warnings, theme);
        remaining = parts[1];
    }

    if remaining.height == 0 {
        return;
    }

    if let Some(ref door) = state.active_door {
        let banner_height: u16 = if door.pending_sas.is_some() { 5 } else { 3 };
        let capped_banner = banner_height.min(remaining.height);
        let parts = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(capped_banner), Constraint::Min(0)])
            .split(remaining);
        render_door_banner(frame, parts[0], door, theme);
        if parts[1].height > 0 {
            render_terminal_pane(frame, parts[1], state, theme);
        }
    } else if let Some(persisted) = state.active_pen_persisted_door()
        && let Some(slug) = state.active_pen.as_deref()
    {
        let capped_banner = 3u16.min(remaining.height);
        let parts = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(capped_banner), Constraint::Min(0)])
            .split(remaining);
        render_persisted_door_banner(frame, parts[0], slug, persisted, theme);
        if parts[1].height > 0 {
            render_terminal_pane(frame, parts[1], state, theme);
        }
    } else {
        render_terminal_pane(frame, remaining, state, theme);
    }
}

fn render_state_error_banner(frame: &mut Frame<'_>, area: Rect, err: &str, theme: &Theme) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.err())
        .title(Span::styled(" State Error ", theme.err()))
        .style(theme.base());
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }
    let clean_err = sanitize_single_line(err);
    let lines = vec![
        Line::from(Span::styled(
            format!("Failed loading local state: {clean_err}"),
            theme.err(),
        )),
        Line::from(Span::styled(
            "Run /doctor here or `hogman doctor` (`hogman doctor --reset-state` for confirmed backup-and-reset).",
            theme.warn(),
        )),
    ];
    let para = Paragraph::new(lines)
        .style(theme.base())
        .wrap(Wrap { trim: false });
    frame.render_widget(para, inner);
}

fn render_warnings_banner(frame: &mut Frame<'_>, area: Rect, warnings: &[String], theme: &Theme) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.warn())
        .title(Span::styled(" Diagnostics Warning ", theme.warn()))
        .style(theme.base());
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }
    let first = warnings
        .first()
        .map(|w| sanitize_single_line(w))
        .unwrap_or_default();
    let suffix = if warnings.len() > 1 {
        format!(" (+{} more — run /doctor)", warnings.len() - 1)
    } else {
        " — run /doctor".to_owned()
    };
    let para = Paragraph::new(Line::from(Span::styled(
        format!("{first}{suffix}"),
        theme.warn(),
    )))
    .style(theme.base())
    .wrap(Wrap { trim: false });
    frame.render_widget(para, inner);
}

fn render_persisted_door_banner(
    frame: &mut Frame<'_>,
    area: Rect,
    pen_slug: &str,
    door: &PersistedDoorBanner,
    theme: &Theme,
) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.warn())
        .title(Span::styled(" [DOOR OPEN] ", theme.banner()))
        .style(theme.banner());
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }
    let slug = sanitize_single_line(pen_slug);
    let rem = format_remaining_ttl(door.expires_at_unix, crate::ops::unix_now_secs());
    let para = Paragraph::new(Line::from(Span::styled(
        format!("Pen '{slug}' open ({rem}) — /approve to review, /close to stop"),
        theme.banner(),
    )))
    .style(theme.banner())
    .wrap(Wrap { trim: false });
    frame.render_widget(para, inner);
}

fn render_door_banner(frame: &mut Frame<'_>, area: Rect, door: &ActiveDoorView, theme: &Theme) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.warn())
        .title(Span::styled(" [DOOR OPEN] PO Box Door ", theme.banner()))
        .style(theme.banner());
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let pen = sanitize_single_line(&door.pen_slug);
    let role = sanitize_single_line(&door.role_label);
    let expires = sanitize_single_line(&door.expires_label);

    let mut lines = vec![Line::from(Span::styled(
        format!(
            "Pen: {pen}  Kind: {role}  Drops: {}/{}  {expires}  (/close to stop)",
            door.knocks_count, door.max_knocks
        ),
        theme.banner(),
    ))];

    if let Some(ref knock) = door.pending_sas {
        let handle = sanitize_single_line(&knock.handle);
        let dev = sanitize_single_line(&knock.device_name);
        let fp = sanitize_single_line(&knock.fingerprint);
        let kind_role = if knock.wants_host {
            "SERVER"
        } else {
            "personal"
        };
        // Security invariant (#5005): NEVER display expected 6-digit SAS code before typing.
        lines.push(Line::from(Span::styled(
            format!(
                "PENDING KNOCK — {handle} / {dev} ({kind_role}, {fp}): type 6-digit SAS shown on joining device (n/Enter skips)"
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

fn render_terminal_pane(frame: &mut Frame<'_>, area: Rect, state: &TuiState, theme: &Theme) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.border_focus())
        .title(Span::styled(" Terminal ", theme.title()))
        .style(theme.base());
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let mut lines = Vec::with_capacity(state.log_lines.len().max(1));
    if state.log_lines.is_empty() && state.busy_status.is_none() {
        lines.push(Line::from(Span::styled(
            "Ready. Type /help for commands or press Ctrl-A for admin.",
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
        if let Some((ref label, frame_idx)) = state.busy_status {
            const SPINNER_FRAMES: [&str; 4] = ["|", "/", "-", "\\"];
            let glyph = SPINNER_FRAMES[frame_idx % SPINNER_FRAMES.len()];
            lines.push(Line::from(Span::styled(
                format!("[{glyph}] {}", sanitize_single_line(label)),
                theme.warn(),
            )));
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

fn render_prompt_bar(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &TuiState,
    theme: &Theme,
    out: &mut RenderOutput,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }

    if state.busy_status.is_some() {
        let mut lines = vec![Line::from(Span::styled(
            "working... (Ctrl-C to cancel)",
            theme.dim(),
        ))];
        if area.height >= 2 {
            lines.push(Line::from(Span::styled(
                "Waiting for command to finish...",
                theme.dim(),
            )));
        }
        let para = Paragraph::new(lines).style(theme.base());
        frame.render_widget(para, area);
        out.cursor_pos = None;
        return;
    }

    let (prompt_label, prompt_style) = match state.pending_confirm.as_ref() {
        Some(PendingConfirmation::Kick { .. }) => ("kick [KICK/y/N]> ", theme.err()),
        Some(PendingConfirmation::DoorKnock { .. }) => {
            ("approve [6-digit SAS / n=skip]> ", theme.warn())
        }
        Some(PendingConfirmation::PoboxEscalation { required_token, .. }) => {
            if *required_token == "SERVER" {
                ("confirm [SERVER / n=skip]> ", theme.err())
            } else {
                ("confirm [OWNER-HANDLE / n=skip]> ", theme.err())
            }
        }
        Some(PendingConfirmation::OwnerDeviceAdd { .. }) => ("device-add [y/N]> ", theme.warn()),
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
        let hint = if area.width >= 76 {
            "/open /share /approve /kick /status /help /quit | Tab: pen | Ctrl-A: admin"
        } else if area.width >= 48 {
            "/open /share /approve /help /quit | Tab | ^A:admin"
        } else {
            "/help | Tab | ^A:admin"
        };
        lines.push(Line::from(Span::styled(hint, theme.dim())));
    }

    let para = Paragraph::new(lines).style(theme.base());
    frame.render_widget(para, area);

    let cursor_col = prompt_width.saturating_add(cursor_chars.saturating_sub(scroll_x));
    let max_x = area.x.saturating_add(area.width.saturating_sub(1));
    let cx = area
        .x
        .saturating_add(u16::try_from(cursor_col).unwrap_or(u16::MAX))
        .min(max_x);
    out.cursor_pos = Some(Position::new(cx, area.y));
}

fn compute_overlay_rect(area: Rect) -> Rect {
    let w = ((u32::from(area.width) * 76) / 100)
        .clamp(36.min(u32::from(area.width.saturating_sub(2))), 86) as u16;
    let h = ((u32::from(area.height) * 78) / 100)
        .clamp(8.min(u32::from(area.height.saturating_sub(2))), 26) as u16;
    let x = area.x.saturating_add(area.width.saturating_sub(w) / 2);
    let y = area.y.saturating_add(area.height.saturating_sub(h) / 2);
    Rect::new(x, y, w.min(area.width), h.min(area.height))
}

#[derive(Debug)]
enum OverlayRowKind {
    Header(&'static str),
    Entry {
        index: usize,
        entry: AdminOverlayEntry,
    },
    Empty(&'static str),
}

fn render_admin_overlay(
    frame: &mut Frame<'_>,
    popup: Rect,
    state: &TuiState,
    theme: &Theme,
    out: &mut RenderOutput,
) {
    let title = if popup.width >= 48 {
        " Admin (Enter: fill cmd · Esc/^A: close) "
    } else {
        " Admin (^A: close) "
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.border_focus())
        .title(Span::styled(title, theme.title()))
        .style(theme.base());
    let inner = block.inner(popup);
    frame.render_widget(Clear, popup);
    frame.render_widget(block, popup);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let entries = build_admin_overlay_entries(state);
    let selected: Option<usize> = if entries.is_empty() {
        None
    } else if let Some(ref key) = state.admin_selected_key {
        entries.iter().position(|e| &e.key == key)
    } else {
        Some(state.admin_selected.min(entries.len() - 1))
    };

    let mut rows: Vec<OverlayRowKind> = Vec::new();
    let mut selected_visual_row: usize = 0;

    let members: Vec<(usize, &AdminOverlayEntry)> = entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.section == AdminOverlaySection::Members)
        .collect();
    rows.push(OverlayRowKind::Header("Members & Devices"));
    if members.is_empty() {
        rows.push(OverlayRowKind::Empty("  (no active members)"));
    } else {
        for (idx, entry) in members {
            if selected == Some(idx) {
                selected_visual_row = rows.len();
            }
            rows.push(OverlayRowKind::Entry {
                index: idx,
                entry: entry.clone(),
            });
        }
    }

    let shares: Vec<(usize, &AdminOverlayEntry)> = entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.section == AdminOverlaySection::Shares)
        .collect();
    rows.push(OverlayRowKind::Header("Servers & Shares"));
    if shares.is_empty() {
        rows.push(OverlayRowKind::Empty("  (no shares)"));
    } else {
        for (idx, entry) in shares {
            if selected == Some(idx) {
                selected_visual_row = rows.len();
            }
            rows.push(OverlayRowKind::Entry {
                index: idx,
                entry: entry.clone(),
            });
        }
    }

    if state.is_active_pen_owner() {
        let pending: Vec<(usize, &AdminOverlayEntry)> = entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.section == AdminOverlaySection::PendingApprovals)
            .collect();
        rows.push(OverlayRowKind::Header("Pending Approvals"));
        if pending.is_empty() {
            rows.push(OverlayRowKind::Empty("  (none pending)"));
        } else {
            for (idx, entry) in pending {
                if selected == Some(idx) {
                    selected_visual_row = rows.len();
                }
                rows.push(OverlayRowKind::Entry {
                    index: idx,
                    entry: entry.clone(),
                });
            }
        }
    }

    let show_preview = inner.height >= 4 && !entries.is_empty();
    let list_height = if show_preview {
        usize::from(inner.height.saturating_sub(1))
    } else {
        usize::from(inner.height)
    };
    let scroll_top = if selected_visual_row >= list_height && list_height > 0 {
        selected_visual_row + 1 - list_height
    } else {
        0
    };

    let mut lines: Vec<Line<'_>> = Vec::with_capacity(usize::from(inner.height));
    for (vis_offset, row) in rows.iter().skip(scroll_top).take(list_height).enumerate() {
        let y = inner
            .y
            .saturating_add(u16::try_from(vis_offset).unwrap_or(0));
        match row {
            OverlayRowKind::Header(label) => {
                lines.push(Line::from(Span::styled((*label).to_owned(), theme.title())));
            }
            OverlayRowKind::Empty(label) => {
                lines.push(Line::from(Span::styled((*label).to_owned(), theme.dim())));
            }
            OverlayRowKind::Entry { index, entry } => {
                let is_sel = selected == Some(*index);
                let row_style = if is_sel { theme.bar() } else { theme.base() };
                let sec_style = if is_sel { theme.bar() } else { theme.dim() };
                let marker = if is_sel { ">" } else { " " };
                let mut spans = vec![
                    Span::styled(format!("{marker} {} ", entry.tag), row_style),
                    Span::styled(entry.primary.clone(), row_style),
                ];
                if let Some(ref sec) = entry.secondary {
                    spans.push(Span::styled(format!(" — {sec}"), sec_style));
                }
                out.hit_targets.push(HitTarget::AdminOverlayRow {
                    rect: Rect::new(inner.x, y, inner.width, 1),
                    key: entry.key.clone(),
                });
                lines.push(Line::from(spans).style(row_style));
            }
        }
    }

    if show_preview {
        while lines.len() < list_height {
            lines.push(Line::from(Span::styled("", theme.base())));
        }
        let preview_line = match selected.and_then(|i| entries.get(i)) {
            Some(entry) => {
                let preview = sanitize_single_line(&entry.command_template);
                format!("Enter fills: {preview}")
            }
            None => "Selection changed after refresh — move with ↑/↓ or press Esc".to_owned(),
        };
        lines.push(Line::from(Span::styled(preview_line, theme.dim())));
    }

    let para = Paragraph::new(lines).style(theme.base());
    frame.render_widget(para, inner);
}
