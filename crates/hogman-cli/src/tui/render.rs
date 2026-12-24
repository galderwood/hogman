//! `lazygit`-style DEC VT100 layout renderer for `hogman vt100`.
//!
//! Layout (`width >= 64 && height >= 16`):
//! - Top 1-row bar: brand, active pen + status, `daemon`/`hostd` health, right-priority alert
//!   badges (`[DOOR OPEN · <rem>]`, `[N PENDING]`, `[GMK!]`), and fail-loud `STATE ERROR` override.
//! - Left accordion rail (~34% width, 4 focusable panels `1`–`4`):
//!   `[1] Pens`, `[2] Devices`, `[3] Shares`, `[4] Doors & Requests` (`Doors/Reqs` `< 34` cols).
//! - Right main pane (~66% width, non-focusable) with `[Details] Messages(N) Activity(!)` sub-tabs.
//! - Bottom 1-row context-sensitive keyhint bar / transient toast / non-blocking spinner.
//! - Inline modals rendered with `Clear` (unconditionally clearing `out.links` so OSC 8 hyperlinks
//!   never bleed over modals), including the full-width borderless `OpenDoorLive` band at `x = 0`.
//!
//! Security invariants:
//! - EVERY untrusted/dynamic string passes through [`sanitize_single_line`] or
//!   [`sanitize_multiline`] before entering a [`Span`] or [`Line`].
//! - Zero `\x1b` bytes are ever written into Ratatui `Buffer` cells.
//! - Post-draw OSC 8 hyperlinks are emitted ONLY for validated Web/Folder `https://<fqdn>` URLs
//!   when un-truncated, visible in the viewport, and `state.modal.is_none()` — NEVER for
//!   `HostShareKind::Game`.
//! - 6-digit SAS verification codes are strictly hidden in passive list & detail views (`B1`) and
//!   rendered ONLY inside [`ModalState::ApproveKnock`].
//! - `NO_COLOR` (`Theme::monochrome()`) emits zero `Color::Rgb` values.

use std::time::Instant;

use hogman_dag::pobox::DoorKind;
use hogman_dag::{GameProtocol, HostShareKind};
use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Position, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Paragraph, Wrap};

use crate::daemon::{AdminMemberView, AdminPenView, AdminShareView};

use super::osc8::{Osc8Link, build_validated_share_https_url};
use super::pobox_door::format_remaining_ttl;
use super::sanitize::sanitize_single_line;
use super::state::{
    ActiveDoorView, ComposeField, ComposeMode, DoorPanelRow, DoorTtlPreset, FocusPanel, LogLevel,
    ModalInput, ModalState, NewShareField, PendingRequestItem, RightTab, TuiState,
};
use super::theme::Theme;

/// Minimum terminal dimensions for the full 2-column `lazygit` layout.
pub const WIDE_LAYOUT_MIN_WIDTH: u16 = 64;
pub const WIDE_LAYOUT_MIN_HEIGHT: u16 = 16;

/// Full-width unbroken `hgd1.` door key length (94 ASCII chars).
pub const DOOR_KEY_RECOMMENDED_COLS: u16 = 94;

/// Side-channel OSC 8 links, modal geometry, and cursor position produced by [`render_with_output`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RenderOutput {
    pub links: Vec<Osc8Link>,
    pub modal_rect: Option<Rect>,
    pub cursor_pos: Option<Position>,
}

/// Renders the entire `hogman vt100` frame purely from `state` and `theme`.
pub fn render(frame: &mut Frame<'_>, state: &TuiState, theme: &Theme) {
    let _ = render_with_output(frame, state, theme);
}

/// Renders the frame and returns post-draw OSC 8 links and cursor position.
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
        let right_len = right.chars().count();
        let left_budget = width.saturating_sub(right_len + 1);
        let left_trunc = truncate_chars(left, left_budget);
        let gap = width.saturating_sub(left_trunc.chars().count() + right_len);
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

    let pending_count = state
        .active_pen
        .as_deref()
        .map_or(0, |slug| state.pending_count_for_pen(slug));
    if pending_count > 0 {
        right_spans.push((format!("[{pending_count} PENDING]"), theme.warn()));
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
        right_width += text.chars().count();
    }

    // 2. Build left side within remaining width budget.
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
    let (hostd_label, hostd_style) = match state.snapshot.services.hostd.as_ref() {
        Some(st) if st.running => ("OK", theme.ok()),
        Some(st) if st.installed => ("OFF", theme.warn()),
        _ => ("--", theme.dim()),
    };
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
        left_parts.push((" H:".to_owned(), theme.dim()));
        left_parts.push((hostd_label.to_owned(), hostd_style));
    } else {
        left_parts.push((" daemon:".to_owned(), theme.dim()));
        left_parts.push((daemon_label.to_owned(), daemon_style));
        left_parts.push((" hostd:".to_owned(), theme.dim()));
        left_parts.push((hostd_label.to_owned(), hostd_style));
    }

    let left_budget = if right_width > 0 {
        width.saturating_sub(right_width + 1)
    } else {
        width
    };
    let mut final_spans: Vec<Span<'_>> = Vec::new();
    let mut used_left: usize = 0;
    for (text, style) in left_parts {
        if used_left >= left_budget {
            break;
        }
        let rem = left_budget - used_left;
        let fitted = truncate_chars(&text, rem);
        used_left += fitted.chars().count();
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

// ---------------------------------------------------------------------------
// Wide 2-Column Workspace & Tiny Fallback
// ---------------------------------------------------------------------------

fn compute_accordion_heights(total_h: u16, focus: FocusPanel) -> [u16; 4] {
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
// Left Accordion Rail (`[1] Pens` .. `[4] Doors & Requests`)
// ---------------------------------------------------------------------------

fn render_left_accordion(frame: &mut Frame<'_>, area: Rect, state: &TuiState, theme: &Theme) {
    let heights = compute_accordion_heights(area.height, state.focus);
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(heights[0]),
            Constraint::Length(heights[1]),
            Constraint::Length(heights[2]),
            Constraint::Length(heights[3]),
        ])
        .split(area);

    for panel in FocusPanel::ALL {
        let rect = rows[panel.index()];
        if rect.height > 0 && rect.width > 0 {
            render_single_left_panel(frame, rect, panel, state, theme);
        }
    }
}

fn render_single_left_panel(
    frame: &mut Frame<'_>,
    area: Rect,
    panel: FocusPanel,
    state: &TuiState,
    theme: &Theme,
) {
    let focused = state.focus == panel;
    let panel_st = state.panel_state(panel);
    let keys = state.keys_for_panel(panel);
    let total = keys.len();
    let sel_idx: Option<usize> = if panel_st.stale_disappeared || total == 0 {
        None
    } else {
        panel_st
            .selected_key
            .as_deref()
            .and_then(|k| keys.iter().position(|x| x == k))
            .or_else(|| Some(panel_st.selected_index.min(total - 1)))
    };

    let title_label = match panel {
        FocusPanel::Pens => "Pens",
        FocusPanel::Devices => "Devices",
        FocusPanel::Shares => "Shares",
        FocusPanel::DoorsRequests => {
            if area.width < 34 {
                "Doors/Reqs"
            } else {
                "Doors & Requests"
            }
        }
    };
    let left_title = format!(" [{}] {title_label} ", panel.number());
    let right_title = if focused {
        let pos = sel_idx.map_or(0, |i| i + 1);
        format!(" [{pos}/{total}] ")
    } else {
        format!(" ({total}) ")
    };

    let has_pending_alert = panel == FocusPanel::DoorsRequests
        && state
            .active_pen
            .as_deref()
            .is_some_and(|slug| state.pending_count_for_pen(slug) > 0);
    let title_style = if focused { theme.title() } else { theme.dim() };
    let count_style = if has_pending_alert {
        theme.warn()
    } else {
        title_style
    };
    let border_type = if focused {
        BorderType::Thick
    } else {
        BorderType::Plain
    };
    let border_style = if focused {
        theme.border_focus()
    } else {
        theme.border()
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(border_type)
        .border_style(border_style)
        .title_top(Line::from(Span::styled(left_title, title_style)).left_aligned())
        .title_top(Line::from(Span::styled(right_title, count_style)).right_aligned())
        .style(theme.base());
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let inner_w = usize::from(inner.width);
    let visible_h = usize::from(inner.height);
    let scroll_top = match sel_idx {
        Some(idx) if idx >= visible_h => idx + 1 - visible_h,
        _ => 0,
    };

    let mut lines: Vec<Line<'_>> = Vec::with_capacity(visible_h);
    match panel {
        FocusPanel::Pens => {
            let pens = &state.snapshot.dashboard.pens;
            if pens.is_empty() {
                if state.snapshot.state_error.is_some() {
                    lines.push(Line::from(Span::styled("State unavailable", theme.err())));
                } else {
                    lines.push(Line::from(Span::styled("(no pens)", theme.dim())));
                }
            } else {
                for (idx, pen) in pens.iter().enumerate().skip(scroll_top).take(visible_h) {
                    let is_sel = sel_idx == Some(idx);
                    let row_style = row_highlight_style(is_sel, focused, theme);
                    let marker = if is_sel { ">" } else { " " };
                    let slug = sanitize_single_line(&pen.pen_slug);
                    let status = sanitize_single_line(&pen.status);
                    let has_door = state.pen_has_open_door(&pen.pen_slug);
                    let req_n = state.pending_count_for_pen(&pen.pen_slug);
                    let door_dot = if has_door { "●" } else { " " };
                    let req_badge = if req_n > 0 {
                        format!(" ({req_n})")
                    } else {
                        String::new()
                    };
                    let right = format!("[{status}]");
                    let left = format!("{marker}{door_dot} {slug}{req_badge}");
                    lines.push(format_two_col_row(
                        &left,
                        &right,
                        inner_w,
                        row_style,
                        if is_sel && focused {
                            row_style
                        } else {
                            status_style(&status, theme)
                        },
                    ));
                }
            }
        }
        FocusPanel::Devices => {
            let members = state
                .active_pen_view()
                .map(|p| p.members.as_slice())
                .unwrap_or(&[]);
            if members.is_empty() {
                let empty_msg = if state.snapshot.state_error.is_some() {
                    "State unavailable"
                } else {
                    "(no active devices)"
                };
                lines.push(Line::from(Span::styled(
                    empty_msg,
                    if state.snapshot.state_error.is_some() {
                        theme.err()
                    } else {
                        theme.dim()
                    },
                )));
            } else {
                for (idx, member) in members.iter().enumerate().skip(scroll_top).take(visible_h) {
                    let is_sel = sel_idx == Some(idx);
                    let row_style = row_highlight_style(is_sel, focused, theme);
                    let marker = if is_sel { ">" } else { " " };
                    let tag = if member.is_host { "[SRV]" } else { "[DEV]" };
                    let star = if member.is_this_device { "*" } else { "" };
                    let dev = sanitize_single_line(&member.device_name);
                    let handle = sanitize_single_line(&member.handle);
                    let left = format!("{marker} {tag} {dev}{star}");
                    let right = format!("@{handle}");
                    let right_style = if is_sel && focused {
                        row_style
                    } else {
                        theme.dim()
                    };
                    lines.push(format_two_col_row(
                        &left,
                        &right,
                        inner_w,
                        row_style,
                        right_style,
                    ));
                }
            }
        }
        FocusPanel::Shares => {
            let shares = state
                .active_pen_view()
                .map(|p| p.shares.as_slice())
                .unwrap_or(&[]);
            if shares.is_empty() {
                let empty_msg = if state.snapshot.state_error.is_some() {
                    "State unavailable"
                } else {
                    "(no shares — n to add)"
                };
                lines.push(Line::from(Span::styled(
                    empty_msg,
                    if state.snapshot.state_error.is_some() {
                        theme.err()
                    } else {
                        theme.dim()
                    },
                )));
            } else {
                for (idx, share) in shares.iter().enumerate().skip(scroll_top).take(visible_h) {
                    let is_sel = sel_idx == Some(idx);
                    let row_style = row_highlight_style(is_sel, focused, theme);
                    let marker = if is_sel { ">" } else { " " };
                    let (badge, badge_style) = share_status_badge(share, theme);
                    let slug = sanitize_single_line(&share.share_slug);
                    let remote_mark = if share.hosted_by_this_device {
                        ""
                    } else {
                        "↗"
                    };
                    let right_w = remote_mark.chars().count();
                    let left_budget = inner_w.saturating_sub(right_w + usize::from(right_w > 0));
                    let prefix = format!("{marker} {badge} ");
                    let slug_budget = left_budget.saturating_sub(prefix.chars().count());
                    let slug_fit = truncate_chars(&slug, slug_budget);
                    let used = prefix.chars().count() + slug_fit.chars().count();
                    let gap = inner_w.saturating_sub(used + right_w);
                    let b_style = if is_sel && focused {
                        row_style
                    } else {
                        badge_style
                    };
                    let mut spans = vec![
                        Span::styled(format!("{marker} "), row_style),
                        Span::styled(badge, b_style),
                        Span::styled(format!(" {slug_fit}"), row_style),
                    ];
                    if gap > 0 {
                        spans.push(Span::styled(" ".repeat(gap), row_style));
                    }
                    if !remote_mark.is_empty() {
                        spans.push(Span::styled(
                            remote_mark,
                            if is_sel && focused {
                                row_style
                            } else {
                                theme.dim()
                            },
                        ));
                    }
                    lines.push(Line::from(spans).style(row_style));
                }
            }
        }
        FocusPanel::DoorsRequests => {
            let rows = state.door_panel_rows();
            if rows.is_empty() {
                lines.push(Line::from(Span::styled(
                    if state.snapshot.state_error.is_some() {
                        "State unavailable"
                    } else {
                        "(no active pen)"
                    },
                    if state.snapshot.state_error.is_some() {
                        theme.err()
                    } else {
                        theme.dim()
                    },
                )));
            } else {
                let now_unix = crate::ops::unix_now_secs();
                for (idx, row) in rows.iter().enumerate().skip(scroll_top).take(visible_h) {
                    let is_sel = sel_idx == Some(idx);
                    let row_style = row_highlight_style(is_sel, focused, theme);
                    let marker = if is_sel { ">" } else { " " };
                    match row {
                        DoorPanelRow::LiveDoor(d) => {
                            let rem = sanitize_single_line(&d.expires_label);
                            let rem_short = rem.strip_suffix(" left").unwrap_or(&rem);
                            let left = format!("{marker}● DOOR OPEN · {rem_short}");
                            let right = format!("({}/{})", d.knocks_count, d.max_knocks);
                            lines.push(format_two_col_row(
                                &left,
                                &right,
                                inner_w,
                                if is_sel { row_style } else { theme.bright() },
                                if is_sel && focused {
                                    row_style
                                } else {
                                    theme.dim()
                                },
                            ));
                        }
                        DoorPanelRow::PersistedDoor(d) => {
                            let rem = format_remaining_ttl(d.expires_at_unix, now_unix);
                            let rem_short = rem.strip_suffix(" left").unwrap_or(&rem);
                            let left = format!("{marker}◐ DOOR OPEN · {rem_short}");
                            let right = "(shell)";
                            lines.push(format_two_col_row(
                                &left,
                                right,
                                inner_w,
                                if is_sel { row_style } else { theme.warn() },
                                if is_sel && focused {
                                    row_style
                                } else {
                                    theme.dim()
                                },
                            ));
                        }
                        DoorPanelRow::NoDoor => {
                            let text = truncate_chars(
                                &format!("{marker} (no open door — o to open)"),
                                inner_w,
                            );
                            let style = if is_sel { row_style } else { theme.dim() };
                            lines.push(Line::from(Span::styled(text, style)).style(style));
                        }
                        DoorPanelRow::Request(req) => {
                            // B1: STRICTLY NEVER include 6-digit SAS in passive list rows!
                            let (tag, label) = match req {
                                PendingRequestItem::JoinDrop {
                                    handle,
                                    device_name,
                                    wants_host,
                                    is_owner_handle_collision,
                                    ..
                                } => {
                                    let suffix = if *is_owner_handle_collision {
                                        " [!OWN]"
                                    } else if *wants_host {
                                        " [SRV]"
                                    } else {
                                        ""
                                    };
                                    (
                                        "[KNK]",
                                        format!(
                                            "@{} / {}{suffix}",
                                            sanitize_single_line(handle),
                                            sanitize_single_line(device_name),
                                        ),
                                    )
                                }
                                PendingRequestItem::JoinBackfill {
                                    handle,
                                    device_name,
                                    ..
                                } => (
                                    "[BFL]",
                                    format!(
                                        "@{} / {}",
                                        sanitize_single_line(handle),
                                        sanitize_single_line(device_name),
                                    ),
                                ),
                                PendingRequestItem::AddOwnDrop { device_name, .. } => {
                                    ("[OWN]", sanitize_single_line(device_name))
                                }
                                PendingRequestItem::OwnerDeviceAdd {
                                    authoritative_handle,
                                    new_device_name,
                                    ..
                                } => (
                                    "[ADD]",
                                    format!(
                                        "@{} / {}",
                                        sanitize_single_line(authoritative_handle),
                                        sanitize_single_line(new_device_name),
                                    ),
                                ),
                            };
                            let prefix = format!("{marker} {tag} ");
                            let rem = inner_w.saturating_sub(prefix.chars().count());
                            let fit = truncate_chars(&label, rem);
                            let tag_style = if is_sel && focused {
                                row_style
                            } else {
                                theme.warn()
                            };
                            let spans = vec![
                                Span::styled(format!("{marker} "), row_style),
                                Span::styled(tag, tag_style),
                                Span::styled(format!(" {fit}"), row_style),
                            ];
                            lines.push(Line::from(spans).style(row_style));
                        }
                    }
                }
            }
        }
    }

    frame.render_widget(Paragraph::new(lines).style(theme.base()), inner);
}

fn row_highlight_style(is_sel: bool, focused: bool, theme: &Theme) -> Style {
    if is_sel {
        if focused {
            theme.bar()
        } else {
            theme.selected_inactive()
        }
    } else {
        theme.base()
    }
}

fn format_two_col_row<'a>(
    left: &str,
    right: &str,
    width: usize,
    left_style: Style,
    right_style: Style,
) -> Line<'a> {
    let right_len = right.chars().count();
    if width == 0 {
        return Line::from(Vec::new());
    }
    if right_len == 0 || right_len + 2 >= width {
        let fit = truncate_chars(left, width);
        let pad = width.saturating_sub(fit.chars().count());
        return Line::from(vec![
            Span::styled(fit, left_style),
            Span::styled(" ".repeat(pad), left_style),
        ])
        .style(left_style);
    }
    let left_budget = width - right_len - 1;
    let left_fit = truncate_chars(left, left_budget);
    let gap = width.saturating_sub(left_fit.chars().count() + right_len);
    Line::from(vec![
        Span::styled(left_fit, left_style),
        Span::styled(" ".repeat(gap), left_style),
        Span::styled(right.to_owned(), right_style),
    ])
    .style(left_style)
}

fn share_status_badge(share: &AdminShareView, theme: &Theme) -> (&'static str, Style) {
    if share.kind == HostShareKind::Game {
        return match share.game_proto {
            Some(GameProtocol::Tcp) => ("[TCP]", theme.bright()),
            Some(GameProtocol::Udp) => ("[UDP]", theme.bright()),
            Some(GameProtocol::TcpUdp) | None => ("[T+U]", theme.bright()),
        };
    }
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
            } else if share.kind == HostShareKind::Folder {
                ("[DIR]", theme.base())
            } else {
                ("[WEB]", theme.base())
            }
        }
        None => {
            if share.kind == HostShareKind::Folder {
                ("[DIR]", theme.dim())
            } else {
                ("[---]", theme.dim())
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Right Main Pane (`Details` / `Messages` / `Activity`)
// ---------------------------------------------------------------------------

struct PendingOsc8Candidate {
    line_index: usize,
    url: String,
    style: Style,
}

fn render_right_pane(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &TuiState,
    theme: &Theme,
    out: &mut RenderOutput,
) {
    let details_lbl = " Details ";
    let messages_lbl = if state.unread_messages > 0 {
        format!(" Messages({}) ", state.unread_messages)
    } else {
        " Messages ".to_owned()
    };
    let activity_lbl = if state.unread_activity_warn {
        " Activity(!) ".to_owned()
    } else {
        " Activity ".to_owned()
    };

    let tab_style = |tab: RightTab, alert: bool| -> Style {
        if state.right_tab == tab {
            theme.bar()
        } else if alert {
            theme.warn()
        } else {
            theme.dim()
        }
    };

    let title_line = Line::from(vec![
        Span::styled(" ", theme.base()),
        Span::styled(details_lbl, tab_style(RightTab::Details, false)),
        Span::styled(" ", theme.base()),
        Span::styled(
            messages_lbl,
            tab_style(RightTab::Messages, state.unread_messages > 0),
        ),
        Span::styled(" ", theme.base()),
        Span::styled(
            activity_lbl,
            tab_style(RightTab::Activity, state.unread_activity_warn),
        ),
        Span::styled(" ", theme.base()),
    ]);

    // Pre-compute content lines so we know exact total rows for scroll % / `[PAUSED · ↓ new]`.
    let inner_width = area.width.saturating_sub(2);
    let inner_height = area.height.saturating_sub(2);

    let (lines, osc8_candidate): (Vec<Line<'_>>, Option<PendingOsc8Candidate>) =
        match state.right_tab {
            RightTab::Details => build_details_lines(state, theme, inner_width),
            RightTab::Messages => (build_messages_lines(state, theme), None),
            RightTab::Activity => (build_activity_lines(state, theme), None),
        };

    let wrap_w = usize::from(inner_width).max(1);
    let visual_heights: Vec<usize> = lines
        .iter()
        .map(|l| l.width().max(1).div_ceil(wrap_w))
        .collect();
    let total_rows: usize = visual_heights.iter().sum();
    let visible_rows = usize::from(inner_height);
    let max_scroll = total_rows.saturating_sub(visible_rows);

    let tab_idx = state.right_tab.index();
    let raw_scroll = state.right_scroll[tab_idx];
    let paused = state.right_scroll_paused[tab_idx];

    let top_row = match state.right_tab {
        RightTab::Details => raw_scroll.min(max_scroll),
        RightTab::Messages | RightTab::Activity => {
            let offset_from_bottom = raw_scroll.min(max_scroll);
            max_scroll.saturating_sub(offset_from_bottom)
        }
    };

    let right_indicator =
        if paused && matches!(state.right_tab, RightTab::Messages | RightTab::Activity) {
            Span::styled(" [PAUSED · ↓ new] ", theme.warn())
        } else if total_rows > visible_rows && max_scroll > 0 {
            let pct = ((top_row.saturating_mul(100)) / max_scroll).min(100);
            Span::styled(format!(" {pct}% "), theme.dim())
        } else {
            Span::styled(" [/]:tabs ", theme.dim())
        };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Plain)
        .border_style(theme.border())
        .title_top(title_line.left_aligned())
        .title_top(Line::from(right_indicator).right_aligned())
        .style(theme.base());
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    // Emit post-draw OSC 8 link ONLY when the validated URL fits un-truncated on its own row
    // inside the visible scrolled viewport of `inner`.
    if let Some(cand) = osc8_candidate
        && cand.url.len() <= usize::from(inner.width)
        && cand.line_index < visual_heights.len()
    {
        let visual_row: usize = visual_heights[..cand.line_index].iter().sum();
        if visual_row >= top_row && visual_row < top_row.saturating_add(visible_rows) {
            let dy = (visual_row - top_row) as u16;
            out.links.push(Osc8Link {
                x: inner.x,
                y: inner.y.saturating_add(dy),
                label: cand.url.clone(),
                url: cand.url,
                style: cand.style,
            });
        }
    }

    let scroll_y = u16::try_from(top_row).unwrap_or(u16::MAX);
    let para = Paragraph::new(lines)
        .style(theme.base())
        .wrap(Wrap { trim: false })
        .scroll((scroll_y, 0));
    frame.render_widget(para, inner);
}

fn build_details_lines<'a>(
    state: &TuiState,
    theme: &Theme,
    inner_width: u16,
) -> (Vec<Line<'a>>, Option<PendingOsc8Candidate>) {
    let mut lines: Vec<Line<'a>> = Vec::new();

    if let Some(ref err) = state.snapshot.state_error {
        lines.push(Line::from(Span::styled("State Error", theme.err())));
        lines.push(Line::from(Span::styled(
            format!("Failed loading local state: {}", sanitize_single_line(err)),
            theme.err(),
        )));
        lines.push(Line::from(Span::styled(
            "Press [D] for hogman doctor, or run `hogman doctor --reset-state` in your shell.",
            theme.warn(),
        )));
        lines.push(Line::from(Span::styled(
            "(Backs up unreadable client_state.json while preserving your keys/ directory.)",
            theme.dim(),
        )));
        return (lines, None);
    }

    if !state.snapshot.snapshot_warnings.is_empty() {
        let first = sanitize_single_line(&state.snapshot.snapshot_warnings[0]);
        let suffix = if state.snapshot.snapshot_warnings.len() > 1 {
            format!(
                " (+{} more — press [D])",
                state.snapshot.snapshot_warnings.len() - 1
            )
        } else {
            " — press [D]".to_owned()
        };
        lines.push(Line::from(vec![
            Span::styled("Diagnostics Warning: ", theme.warn()),
            Span::styled(format!("{first}{suffix}"), theme.warn()),
        ]));
        lines.push(Line::from(""));
    }

    let Some(pen) = state.active_pen_view() else {
        lines.push(Line::from(Span::styled(
            "No pens found in local state. Run `hogman init` or `hogman knock` in your shell.",
            theme.dim(),
        )));
        return (lines, None);
    };

    match state.focus {
        FocusPanel::Pens => {
            append_pen_overview_lines(&mut lines, state, pen, theme);
            (lines, None)
        }
        FocusPanel::Devices => {
            match state.selected_device() {
                Ok(Some(dev)) => append_device_inspector_lines(&mut lines, pen, dev, theme),
                Ok(None) => lines.push(Line::from(Span::styled(
                    "No active devices in this pen.",
                    theme.dim(),
                ))),
                Err(_) => lines.push(Line::from(Span::styled(
                    "Selection changed after refresh — move with j/k to pick a device.",
                    theme.warn(),
                ))),
            }
            (lines, None)
        }
        FocusPanel::Shares => {
            let osc8 = match state.selected_share() {
                Ok(Some(share)) => {
                    append_share_inspector_lines(&mut lines, pen, share, theme, inner_width)
                }
                Ok(None) => {
                    lines.push(Line::from(Span::styled(
                        "No shares published. Press [n] to publish a local share.",
                        theme.dim(),
                    )));
                    None
                }
                Err(_) => {
                    lines.push(Line::from(Span::styled(
                        "Selection changed after refresh — move with j/k to pick a share.",
                        theme.warn(),
                    )));
                    None
                }
            };
            (lines, osc8)
        }
        FocusPanel::DoorsRequests => {
            match state.selected_door_row() {
                Ok(Some(row)) => append_door_inspector_lines(&mut lines, pen, &row, theme),
                Ok(None) => lines.push(Line::from(Span::styled(
                    "No open doors or pending requests.",
                    theme.dim(),
                ))),
                Err(_) => lines.push(Line::from(Span::styled(
                    "Selection changed after refresh — move with j/k to pick a row.",
                    theme.warn(),
                ))),
            }
            (lines, None)
        }
    }
}

fn kv_line<'a>(
    label: &'static str,
    value: impl Into<String>,
    value_style: Style,
    theme: &Theme,
) -> Line<'a> {
    Line::from(vec![
        Span::styled(format!("{label:<14}"), theme.dim()),
        Span::styled(value.into(), value_style),
    ])
}

fn append_pen_overview_lines<'a>(
    lines: &mut Vec<Line<'a>>,
    state: &TuiState,
    pen: &AdminPenView,
    theme: &Theme,
) {
    let pen_name = sanitize_single_line(&pen.pen_name);
    let pen_slug = sanitize_single_line(&pen.pen_slug);
    let pen_apex = sanitize_single_line(&pen.pen_apex);
    let pen_status = sanitize_single_line(&pen.status);

    lines.push(Line::from(Span::styled(
        format!("Pen Overview · {pen_name} ({pen_slug})"),
        theme.title(),
    )));
    lines.push(Line::from(""));
    lines.push(kv_line("Apex:", pen_apex, theme.base(), theme));
    lines.push(kv_line(
        "Status:",
        pen_status.clone(),
        status_style(&pen_status, theme),
        theme,
    ));

    let role_str = match (pen.local_is_owner, pen.local_is_host) {
        (true, true) => "Owner (sk_owner present) + Active Host",
        (true, false) => "Owner (sk_owner present)",
        (false, true) => "Member + Active Host",
        (false, false) => "Member (personal)",
    };
    lines.push(kv_line(
        "Local Role:",
        role_str,
        if pen.local_is_owner {
            theme.bright()
        } else {
            theme.base()
        },
        theme,
    ));
    lines.push(kv_line(
        "Authority:",
        format!(
            "head_seq={} · owner_epoch={} · gmk_epoch={}",
            pen.head_seq, pen.owner_epoch, pen.gmk_epoch
        ),
        theme.base(),
        theme,
    ));
    let proxy_str = match pen.proxy_port {
        Some(port) => format!("127.0.0.1:{port} (per-pen PQ SNI proxy)"),
        None => "offline".to_owned(),
    };
    lines.push(kv_line(
        "Blind Proxy:",
        proxy_str,
        if pen.proxy_port.is_some() {
            theme.ok()
        } else {
            theme.dim()
        },
        theme,
    ));

    let daemon_summary = match state.snapshot.services.daemon.as_ref() {
        Some(s) if s.running => match s.pid {
            Some(pid) => format!("hogman-daemon OK (pid {pid})"),
            None => "hogman-daemon OK".to_owned(),
        },
        Some(s) if s.installed => "hogman-daemon stopped".to_owned(),
        _ if state.snapshot.daemon_running => "hogman-daemon socket ready".to_owned(),
        _ => "hogman-daemon offline".to_owned(),
    };
    let hostd_summary = match state.snapshot.services.hostd.as_ref() {
        Some(s) if s.running => match s.pid {
            Some(pid) => format!("hogman-hostd OK (pid {pid})"),
            None => "hogman-hostd OK".to_owned(),
        },
        Some(s) if s.installed => "hogman-hostd stopped".to_owned(),
        _ => "hogman-hostd not installed".to_owned(),
    };
    lines.push(kv_line(
        "Services:",
        format!("{daemon_summary} · {hostd_summary}"),
        theme.base(),
        theme,
    ));

    let pending_n = state.pending_count_for_pen(&pen.pen_slug);
    lines.push(kv_line(
        "Counts:",
        format!(
            "{} devices ({} revoked) · {} shares · {} pending",
            pen.members.len(),
            pen.revoked_device_count,
            pen.shares.len(),
            pending_n
        ),
        theme.base(),
        theme,
    ));

    if let Some(delete_at) = pen.delete_at_unix {
        let rem = format_remaining_ttl(delete_at, crate::ops::unix_now_secs());
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("PENDING DELETE ({rem}) — cancel with `hogman pen cancel-delete {pen_slug}`."),
            theme.err(),
        )));
    }

    if pen.local_is_owner && pen.self_revokes_since_gmk_rotation > 0 {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "GMK NOTICE: {} device(s) left via self-revoke since last GMK rotation (gmk_epoch={}).",
                pen.self_revokes_since_gmk_rotation, pen.gmk_epoch
            ),
            theme.warn(),
        )));
    }

    if !pen.expiring_cert_grants.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "Expiring Host CertGrants ({}):",
                pen.expiring_cert_grants.len()
            ),
            theme.warn(),
        )));
        for g in &pen.expiring_cert_grants {
            let days = (g.remaining_secs.max(0) + 43_199) / 86_400;
            let host_short: String = g.host_pubkey_hex.chars().take(12).collect();
            lines.push(Line::from(Span::styled(
                format!(
                    "  host {host_short} ({}) — ~{days}d left",
                    sanitize_single_line(&g.scope)
                ),
                theme.warn(),
            )));
        }
    }

    if !pen.auto_renew_audit.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("Recent Auto-Renewals ({}):", pen.auto_renew_audit.len()),
            theme.dim(),
        )));
        for entry in pen.auto_renew_audit.iter().rev().take(3) {
            let host_short: String = entry.host_pubkey_hex.chars().take(12).collect();
            lines.push(Line::from(Span::styled(
                format!(
                    "  host {host_short} ({}) renewed",
                    sanitize_single_line(&entry.scope)
                ),
                theme.ok(),
            )));
        }
    }

    if !pen.staged_recovery_keys.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Staged Recovery Keys:",
            theme.warn(),
        )));
        for note in &pen.staged_recovery_keys {
            lines.push(Line::from(Span::styled(
                format!("  {}", sanitize_single_line(note)),
                theme.warn(),
            )));
        }
    }

    if !pen.pending_notices.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("Pending Notices ({}):", pen.pending_notices.len()),
            theme.warn(),
        )));
        for n in &pen.pending_notices {
            let desc = match n.kind.as_str() {
                "new_member_device" => format!(
                    "  New device: @{} / {} ({})",
                    sanitize_single_line(n.handle.as_deref().unwrap_or("?")),
                    sanitize_single_line(n.device_name.as_deref().unwrap_or("?")),
                    sanitize_single_line(n.short_fingerprint.as_deref().unwrap_or("?")),
                ),
                "new_member_device_overflow" => format!(
                    "  +{} additional new device notices",
                    n.overflow_count.unwrap_or(0)
                ),
                "hosting_enabled" => "  Hosting enabled on this device".to_owned(),
                other => format!("  {}", sanitize_single_line(other)),
            };
            lines.push(Line::from(Span::styled(desc, theme.warn())));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Actions: [o] open door · [m] DM · [s] shout · [r] sync · [D] doctor · [y] copy slug",
        theme.dim(),
    )));
}

fn append_device_inspector_lines<'a>(
    lines: &mut Vec<Line<'a>>,
    pen: &AdminPenView,
    dev: &AdminMemberView,
    theme: &Theme,
) {
    let handle = sanitize_single_line(&dev.handle);
    let dev_name = sanitize_single_line(&dev.device_name);
    let fp = sanitize_single_line(&dev.fingerprint);
    let pk_hex = sanitize_single_line(&dev.device_pubkey_hex);

    lines.push(Line::from(Span::styled(
        format!("Device Inspector · @{handle} / {dev_name}"),
        theme.title(),
    )));
    lines.push(Line::from(""));

    let mut role = if dev.is_host {
        "[SRV] SERVER (host)".to_owned()
    } else {
        "[DEV] personal".to_owned()
    };
    if dev.is_this_device {
        role.push_str(" · THIS DEVICE");
    }
    if dev.is_owner_handle {
        role.push_str(" · OWNER HANDLE");
    }
    lines.push(kv_line(
        "Role:",
        role,
        if dev.is_host {
            theme.bright()
        } else {
            theme.base()
        },
        theme,
    ));
    lines.push(kv_line("Key ID:", fp, theme.bright(), theme));
    lines.push(kv_line("Ed25519 Pub:", pk_hex, theme.dim(), theme));

    let grant_str = match dev.active_cert_grant_expires_at_unix {
        Some(exp) => {
            let rem = format_remaining_ttl(exp, crate::ops::unix_now_secs());
            if dev.auto_renew_enabled {
                format!("{rem} (auto-renew)")
            } else {
                rem
            }
        }
        None if dev.is_host => "none / expired".to_owned(),
        None => "none (personal device)".to_owned(),
    };
    lines.push(kv_line(
        "Cert Grant:",
        grant_str,
        if dev.active_cert_grant_expires_at_unix.is_some() {
            theme.ok()
        } else {
            theme.dim()
        },
        theme,
    ));
    lines.push(kv_line(
        "Shares:",
        format!("{} active share(s)", dev.share_count),
        theme.base(),
        theme,
    ));

    lines.push(Line::from(""));
    let kick_hint = if !pen.local_is_owner {
        "owner-only: kick"
    } else if dev.is_this_device {
        "[x] kick blocked (use hogman recover)"
    } else {
        "[x] kick/revoke"
    };
    lines.push(Line::from(Span::styled(
        format!("Actions: [m] DM @{handle} · [y] copy Key ID · {kick_hint}"),
        theme.dim(),
    )));
}

fn append_share_inspector_lines<'a>(
    lines: &mut Vec<Line<'a>>,
    pen: &AdminPenView,
    share: &AdminShareView,
    theme: &Theme,
    inner_width: u16,
) -> Option<PendingOsc8Candidate> {
    let slug = sanitize_single_line(&share.share_slug);
    let display_name = sanitize_single_line(&share.display_name);
    let host_dev = sanitize_single_line(&share.host_device_name);
    let pen_slug = sanitize_single_line(&pen.pen_slug);
    let (badge, _) = share_status_badge(share, theme);

    lines.push(Line::from(Span::styled(
        format!("Share Inspector · {slug} ({display_name})"),
        theme.title(),
    )));
    lines.push(Line::from(""));

    let kind_label = match share.kind {
        HostShareKind::Web => format!("Web {badge}"),
        HostShareKind::Folder => format!("Folder {badge}"),
        HostShareKind::Game => {
            let proto = match share.game_proto {
                Some(GameProtocol::Tcp) => "TCP",
                Some(GameProtocol::Udp) => "UDP",
                Some(GameProtocol::TcpUdp) => "TCP+UDP",
                None => "Game",
            };
            match share.default_port {
                Some(p) => format!("Game ({proto} :{p}) {badge}"),
                None => format!("Game ({proto}) {badge}"),
            }
        }
    };
    lines.push(kv_line("Kind:", kind_label, theme.bright(), theme));

    let mut osc8_candidate = None;
    if share.kind == HostShareKind::Game {
        // NEVER emit an https:// URL or OSC 8 link for HostShareKind::Game.
        let connect_cmd = format!("hogman game connect --pen {pen_slug} {slug}");
        lines.push(kv_line("Connect CLI:", connect_cmd, theme.bright(), theme));
    } else if let Some(url) = build_validated_share_https_url(&share.fqdn) {
        let link_style = theme.ok().add_modifier(Modifier::UNDERLINED);
        lines.push(Line::from(Span::styled(
            "HTTPS URL (OSC 8 clickable):",
            theme.dim(),
        )));
        let url_line_idx = lines.len();
        lines.push(Line::from(Span::styled(url.clone(), link_style)));
        if url.len() <= usize::from(inner_width) {
            osc8_candidate = Some(PendingOsc8Candidate {
                line_index: url_line_idx,
                url,
                style: link_style,
            });
        }
    } else {
        lines.push(kv_line(
            "FQDN:",
            sanitize_single_line(&share.fqdn),
            theme.base(),
            theme,
        ));
    }

    let tls_str = if share.kind == HostShareKind::Game {
        "n/a (Direct-Only ALPN_GAME QUIC)".to_owned()
    } else {
        share
            .cert_status
            .as_deref()
            .map(sanitize_single_line)
            .unwrap_or_else(|| "unknown".to_owned())
    };
    lines.push(kv_line("TLS Status:", tls_str, theme.base(), theme));

    let host_suffix = if share.hosted_by_this_device {
        "(this machine)"
    } else {
        "(remote host)"
    };
    lines.push(kv_line(
        "Host Device:",
        format!("{host_dev} {host_suffix}"),
        if share.hosted_by_this_device {
            theme.ok()
        } else {
            theme.base()
        },
        theme,
    ));

    let upstream_str = if share.hosted_by_this_device {
        share
            .upstream_target
            .as_deref()
            .map(sanitize_single_line)
            .unwrap_or_else(|| "(configured in local shares.json)".to_owned())
    } else {
        "(local to remote hostd)".to_owned()
    };
    lines.push(kv_line("Upstream:", upstream_str, theme.dim(), theme));

    let proxy_str = match pen.proxy_port {
        Some(port) => format!("127.0.0.1:{port}"),
        None => "offline".to_owned(),
    };
    lines.push(kv_line("Local Proxy:", proxy_str, theme.base(), theme));

    lines.push(Line::from(""));
    let copy_what = if share.kind == HostShareKind::Game {
        "connect cmd"
    } else {
        "URL"
    };
    let rem_hint = if share.hosted_by_this_device {
        "[x] remove share"
    } else {
        "[x] remove on host only"
    };
    lines.push(Line::from(Span::styled(
        format!("Actions: [y] copy {copy_what} · [n] new share · {rem_hint}"),
        theme.dim(),
    )));

    osc8_candidate
}

fn append_door_inspector_lines<'a>(
    lines: &mut Vec<Line<'a>>,
    pen: &AdminPenView,
    row: &DoorPanelRow,
    theme: &Theme,
) {
    let pen_slug = sanitize_single_line(&pen.pen_slug);
    match row {
        DoorPanelRow::NoDoor => {
            let kind_str = if pen.local_is_owner {
                "JoinPen (owner, 1..=10 drops)"
            } else {
                "AddOwnDevice (member, 1 drop)"
            };
            lines.push(Line::from(Span::styled(
                format!("PO Box Door · {pen_slug}"),
                theme.title(),
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!("No door is currently open on '{pen_slug}'."),
                theme.dim(),
            )));
            lines.push(Line::from(Span::styled(
                format!("Press [o] to open a {kind_str} door (default 1h, max 7d)."),
                theme.bright(),
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Single-door policy: at most one open door per pen per device.",
                theme.dim(),
            )));
        }
        DoorPanelRow::LiveDoor(d) => {
            let role = sanitize_single_line(&d.role_label);
            let rem = sanitize_single_line(&d.expires_label);
            lines.push(Line::from(Span::styled(
                format!("● DOOR OPEN · {role} · {rem}"),
                theme.banner(),
            )));
            lines.push(Line::from(""));
            lines.push(kv_line(
                "Door ID:",
                sanitize_single_line(&d.window_id_hex),
                theme.base(),
                theme,
            ));
            lines.push(kv_line(
                "Drops used:",
                format!("{} / {}", d.knocks_count, d.max_knocks),
                theme.base(),
                theme,
            ));
            lines.push(kv_line(
                "Origin:",
                "Live session poller active (2s)",
                theme.ok(),
                theme,
            ));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Press [o] or [Enter] to show the full-width borderless hgd1. key band.",
                theme.bright(),
            )));
            lines.push(Line::from(Span::styled(
                "Press [y] to copy the 94-char hgd1. key · [c] to close door now.",
                theme.dim(),
            )));
        }
        DoorPanelRow::PersistedDoor(d) => {
            let rem = format_remaining_ttl(d.expires_at_unix, crate::ops::unix_now_secs());
            lines.push(Line::from(Span::styled(
                format!("◐ DOOR OPEN (shell) · {rem}"),
                theme.banner(),
            )));
            lines.push(Line::from(""));
            lines.push(kv_line(
                "Door ID:",
                sanitize_single_line(&d.door_id_hex),
                theme.base(),
                theme,
            ));
            lines.push(kv_line(
                "Origin:",
                "Opened from shell CLI (pobox_doors.json)",
                theme.warn(),
                theme,
            ));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Press [o] to close & issue a fresh key · [c] to close door now.",
                theme.dim(),
            )));
        }
        DoorPanelRow::Request(req) => {
            // B1: STRICTLY NEVER display the 6-digit SAS code in passive Details view!
            match req {
                PendingRequestItem::JoinDrop {
                    door_id_hex,
                    handle,
                    device_name,
                    fingerprint,
                    wants_host,
                    is_owner_handle_collision,
                    ..
                } => {
                    lines.push(Line::from(Span::styled(
                        "Pending JoinPen Request",
                        theme.warn(),
                    )));
                    lines.push(Line::from(""));
                    lines.push(kv_line(
                        "Handle:",
                        format!("@{}", sanitize_single_line(handle)),
                        theme.bright(),
                        theme,
                    ));
                    lines.push(kv_line(
                        "New Device:",
                        sanitize_single_line(device_name),
                        theme.base(),
                        theme,
                    ));
                    let (role_str, role_style) = if *is_owner_handle_collision {
                        (
                            "[!OWN] OWNER-HANDLE collision (host forced OFF; Step 2 OWNER-HANDLE)",
                            theme.err(),
                        )
                    } else if *wants_host {
                        (
                            "[SRV] SERVER (requires Step 2 exact SERVER token)",
                            theme.err(),
                        )
                    } else {
                        ("[DEV] personal", theme.base())
                    };
                    lines.push(kv_line("Role:", role_str, role_style, theme));
                    lines.push(kv_line(
                        "Key ID:",
                        sanitize_single_line(fingerprint),
                        theme.bright(),
                        theme,
                    ));
                    lines.push(kv_line(
                        "Door ID:",
                        sanitize_single_line(door_id_hex),
                        theme.dim(),
                        theme,
                    ));
                    lines.push(Line::from(""));
                    lines.push(Line::from(Span::styled(
                        "6-digit SAS verification code is hidden in passive view (B1).",
                        theme.warn(),
                    )));
                    lines.push(Line::from(Span::styled(
                        "Press [a] or [Enter] to open the D-109 verification modal.",
                        theme.bright(),
                    )));
                }
                PendingRequestItem::JoinBackfill {
                    door_id_hex,
                    handle,
                    device_name,
                    fingerprint,
                    is_owner_handle_collision,
                    ..
                } => {
                    lines.push(Line::from(Span::styled(
                        "Pending Directory Backfill (already active in Layer-0)",
                        theme.warn(),
                    )));
                    lines.push(Line::from(""));
                    lines.push(kv_line(
                        "Handle:",
                        format!("@{}", sanitize_single_line(handle)),
                        theme.bright(),
                        theme,
                    ));
                    lines.push(kv_line(
                        "Device:",
                        sanitize_single_line(device_name),
                        theme.base(),
                        theme,
                    ));
                    lines.push(kv_line(
                        "Key ID:",
                        sanitize_single_line(fingerprint),
                        theme.bright(),
                        theme,
                    ));
                    lines.push(kv_line(
                        "Door ID:",
                        sanitize_single_line(door_id_hex),
                        theme.dim(),
                        theme,
                    ));
                    if *is_owner_handle_collision {
                        lines.push(Line::from(Span::styled(
                            "Owner-handle collision: requires exact OWNER-HANDLE confirmation.",
                            theme.err(),
                        )));
                    }
                    lines.push(Line::from(""));
                    lines.push(Line::from(Span::styled(
                        "Press [a] or [Enter] to backfill the encrypted directory entry.",
                        theme.bright(),
                    )));
                }
                PendingRequestItem::AddOwnDrop {
                    door_id_hex,
                    handle,
                    device_name,
                    fingerprint,
                    ..
                } => {
                    lines.push(Line::from(Span::styled(
                        "Pending AddOwnDevice Request (forward to pen owner)",
                        theme.warn(),
                    )));
                    lines.push(Line::from(""));
                    lines.push(kv_line(
                        "Handle:",
                        format!("@{}", sanitize_single_line(handle)),
                        theme.bright(),
                        theme,
                    ));
                    lines.push(kv_line(
                        "New Device:",
                        sanitize_single_line(device_name),
                        theme.base(),
                        theme,
                    ));
                    lines.push(kv_line("Role:", "[DEV] personal only", theme.base(), theme));
                    lines.push(kv_line(
                        "Key ID:",
                        sanitize_single_line(fingerprint),
                        theme.bright(),
                        theme,
                    ));
                    lines.push(kv_line(
                        "Door ID:",
                        sanitize_single_line(door_id_hex),
                        theme.dim(),
                        theme,
                    ));
                    lines.push(Line::from(""));
                    lines.push(Line::from(Span::styled(
                        "6-digit SAS verification code is hidden in passive view (B1).",
                        theme.warn(),
                    )));
                    lines.push(Line::from(Span::styled(
                        "Press [a] or [Enter] to verify the 6-digit code & forward to owner.",
                        theme.bright(),
                    )));
                }
                PendingRequestItem::OwnerDeviceAdd {
                    msg_id_hex,
                    authoritative_handle,
                    requester_device_name,
                    new_device_name,
                    fingerprint,
                } => {
                    lines.push(Line::from(Span::styled(
                        "Pending Owner Device-Add Request (pobox/owner)",
                        theme.warn(),
                    )));
                    lines.push(Line::from(""));
                    lines.push(kv_line(
                        "Handle:",
                        format!(
                            "@{} (authoritative directory handle)",
                            sanitize_single_line(authoritative_handle)
                        ),
                        theme.bright(),
                        theme,
                    ));
                    lines.push(kv_line(
                        "Via Device:",
                        format!(
                            "{} (already verified 6-digit SAS)",
                            sanitize_single_line(requester_device_name)
                        ),
                        theme.base(),
                        theme,
                    ));
                    lines.push(kv_line(
                        "New Device:",
                        sanitize_single_line(new_device_name),
                        theme.base(),
                        theme,
                    ));
                    lines.push(kv_line("Role:", "[DEV] personal only", theme.base(), theme));
                    lines.push(kv_line(
                        "Key ID:",
                        sanitize_single_line(fingerprint),
                        theme.bright(),
                        theme,
                    ));
                    lines.push(kv_line(
                        "Message ID:",
                        sanitize_single_line(msg_id_hex),
                        theme.dim(),
                        theme,
                    ));
                    lines.push(Line::from(""));
                    lines.push(Line::from(Span::styled(
                        "Press [a] or [Enter] to approve or skip this device-add request.",
                        theme.bright(),
                    )));
                }
            }
        }
    }
}

fn build_messages_lines<'a>(state: &TuiState, theme: &Theme) -> Vec<Line<'a>> {
    let mut lines: Vec<Line<'a>> = Vec::new();
    let Some(pen) = state.active_pen_view() else {
        lines.push(Line::from(Span::styled(
            if state.snapshot.state_error.is_some() {
                "Messages unavailable while local state is unreadable."
            } else {
                "No pen selected."
            },
            theme.dim(),
        )));
        return lines;
    };

    let pen_slug = sanitize_single_line(&pen.pen_slug);

    // 1. Pinned owner shout callout (latest pinned shout).
    if let Some(pinned) = pen.inbox_messages.iter().rev().find(|m| m.pinned) {
        let seq_tag = pinned
            .shout_seq
            .map_or_else(|| "PIN".to_owned(), |s| format!("PIN #{s}"));
        let sender = sanitize_single_line(&pinned.sender_handle);
        let body = sanitize_single_line(&pinned.body_text);
        lines.push(Line::from(Span::styled(
            format!("[{seq_tag}] @{sender}: {body}"),
            theme.banner(),
        )));
        lines.push(Line::from(""));
    }

    // 2. Chronological text messages (`#pen` shouts + DMs).
    let now_unix = crate::ops::unix_now_secs();
    for msg in &pen.inbox_messages {
        let ts = format_unix_hhmm(msg.sent_at_unix);
        let sender = sanitize_single_line(&msg.sender_handle);
        let body = sanitize_single_line(&msg.body_text);
        let (tag, tag_style) = match msg.kind_label.as_str() {
            "pinned_shout" => (
                match msg.shout_seq {
                    Some(seq) => format!("[#{pen_slug} #{seq} PIN]"),
                    None => format!("[#{pen_slug} PIN]"),
                },
                theme.warn(),
            ),
            "shout" => (
                match msg.shout_seq {
                    Some(seq) => format!("[#{pen_slug} #{seq}]"),
                    None => format!("[#{pen_slug}]"),
                },
                theme.ok(),
            ),
            _ => ("[DM]".to_owned(), theme.bright()),
        };
        lines.push(Line::from(vec![
            Span::styled(format!("[{ts}] "), theme.dim()),
            Span::styled(format!("{tag} "), tag_style),
            Span::styled(format!("@{sender}: "), theme.bright()),
            Span::styled(body, theme.base()),
        ]));
    }

    // 3. Strictly metadata-only `SecretDrop` lines (NEVER plaintext or ciphertext!).
    for sec in &pen.sealed_secrets {
        let sender = sanitize_single_line(&sec.sender_handle);
        let msg_id = sanitize_single_line(&sec.msg_id_hex);
        let short_id: String = msg_id.chars().take(8).collect();
        let size_str = sec
            .size_bytes
            .map_or_else(|| "sealed".to_owned(), format_bytes_brief);
        let rem = format_remaining_ttl(sec.expires_at_unix, now_unix);
        lines.push(Line::from(vec![
            Span::styled(format!("[SECRET {short_id}] "), theme.warn()),
            Span::styled(
                format!("from @{sender} ({size_str}, {rem}) — sealed at rest"),
                theme.base(),
            ),
        ]));
        lines.push(Line::from(Span::styled(
            format!("  decrypt: hogman inbox read-secret {msg_id} --out <file>"),
            theme.dim(),
        )));
    }

    // 4. Strictly metadata-only `AgentResult` lines (NEVER raw `.bin` bytes!).
    for ar in &pen.agent_results {
        let ts = format_unix_hhmm(ar.sent_at_unix);
        let sender = sanitize_single_line(&ar.sender_handle);
        let msg_id = sanitize_single_line(&ar.msg_id_hex);
        let short_id: String = msg_id.chars().take(8).collect();
        let size_str = format_bytes_brief(ar.size_bytes);
        lines.push(Line::from(vec![
            Span::styled(format!("[{ts}] "), theme.dim()),
            Span::styled(format!("[AGENT {short_id}] "), theme.warn()),
            Span::styled(format!("from @{sender} ({size_str})"), theme.base()),
        ]));
        lines.push(Line::from(Span::styled(
            "  isolated binary artifact (never rendered raw)",
            theme.dim(),
        )));
    }

    if lines.is_empty() {
        lines.push(Line::from(Span::styled(
            "No messages yet. Press [m] to send a DM or [s] for a #pen shout.",
            theme.dim(),
        )));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Synced via hogman-daemon · [m] send DM · [s] pen shout · [r] resync",
        theme.dim(),
    )));
    lines
}

fn build_activity_lines<'a>(state: &TuiState, theme: &Theme) -> Vec<Line<'a>> {
    if state.log_lines.is_empty() {
        return vec![Line::from(Span::styled(
            "No activity yet. Press [r] to sync, [D] for doctor, or [?] for keybindings.",
            theme.dim(),
        ))];
    }
    state
        .log_lines
        .iter()
        .map(|entry| {
            let style = match entry.level {
                LogLevel::Info => theme.base(),
                LogLevel::Ok => theme.ok(),
                LogLevel::Warn => theme.warn(),
                LogLevel::Error => theme.err(),
                LogLevel::Command => theme.bright(),
            };
            Line::from(Span::styled(sanitize_single_line(&entry.text), style))
        })
        .collect()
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
            LogLevel::Info | LogLevel::Command => theme.bright(),
        };
        let right = "?:help  q:quit";
        let line = format_two_col_row(&sanitize_single_line(msg), right, width, style, theme.dim());
        frame.render_widget(Paragraph::new(line).style(theme.base()), area);
        return;
    }

    let left = if area.width < 88 {
        match state.focus {
            FocusPanel::Pens => "j/k:pen o:open m:dm s:shout r:sync D:doc",
            FocusPanel::Devices => "j/k:sel m:dm x:kick y:copy o:open",
            FocusPanel::Shares => "j/k:sel n:new x:rem y:copy o:open",
            FocusPanel::DoorsRequests => "j/k:sel a:appr o:open c:close y:copy",
        }
    } else {
        match state.focus {
            FocusPanel::Pens => "j/k:pen  o:open  m:dm  s:shout  r:sync  D:doctor  y:copy",
            FocusPanel::Devices => "j/k:sel  m:dm  x:kick  y:copy-id  o:open  r:sync",
            FocusPanel::Shares => "j/k:sel  n:new  x:remove  y:copy-url  o:open  r:sync",
            FocusPanel::DoorsRequests => "j/k:sel  a:approve  o:open  c:close  y:copy  r:sync",
        }
    };
    let right = if area.width < 88 {
        "?:help q:quit"
    } else {
        "[/]:tabs  Ctrl-U/D:scroll  ?:help  q:quit"
    };
    let line = format_two_col_row(left, right, width, theme.base(), theme.dim());
    frame.render_widget(Paragraph::new(line).style(theme.base()), area);
}

// ---------------------------------------------------------------------------
// Inline Modals (with `Clear` + Full-Width Borderless `OpenDoorLive` Band)
// ---------------------------------------------------------------------------

fn render_modal(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &TuiState,
    modal: &ModalState,
    theme: &Theme,
    now: Instant,
    out: &mut RenderOutput,
) {
    if area.width < 12 || area.height < 5 {
        return;
    }

    if let ModalState::OpenDoorLive { pen_slug } = modal {
        render_open_door_live_band(frame, area, state, pen_slug, theme, out);
        return;
    }

    let (title, border_style, desired_w, desired_h): (String, Style, u16, u16) = match modal {
        ModalState::OpenDoorConfig { pen_slug, .. } => (
            format!(" Open PO Box Door · {} ", sanitize_single_line(pen_slug)),
            theme.border_focus(),
            66,
            13,
        ),
        ModalState::OpenDoorAlreadyExists { pen_slug, .. } => (
            format!(" Door Already Open · {} ", sanitize_single_line(pen_slug)),
            theme.warn(),
            66,
            10,
        ),
        ModalState::OpenDoorLive { .. } => unreachable!(),
        ModalState::ApproveKnock {
            pen_slug,
            door_kind,
            ..
        } => {
            let kind = match door_kind {
                DoorKind::JoinPen => "JoinPen",
                DoorKind::AddOwnDevice => "AddOwnDevice",
            };
            (
                format!(" Approve {kind} · {} ", sanitize_single_line(pen_slug)),
                theme.warn(),
                72,
                16,
            )
        }
        ModalState::ApproveEscalation { required_token, .. } => (
            format!(" SECURITY ESCALATION · {required_token} "),
            theme.err(),
            72,
            13,
        ),
        ModalState::ApproveOwnerDeviceAdd { pen_slug, .. } => (
            format!(
                " Approve Owner Device-Add · {} ",
                sanitize_single_line(pen_slug)
            ),
            theme.warn(),
            72,
            13,
        ),
        ModalState::ApproveBackfill { pen_slug, .. } => (
            format!(
                " Approve Directory Backfill · {} ",
                sanitize_single_line(pen_slug)
            ),
            theme.warn(),
            72,
            13,
        ),
        ModalState::KickDevice { pen_slug, .. } => (
            format!(
                " Kick (Revoke) Device · {} ",
                sanitize_single_line(pen_slug)
            ),
            theme.err(),
            72,
            14,
        ),
        ModalState::NewShare { pen_slug, .. } => (
            format!(" New Local Share · {} ", sanitize_single_line(pen_slug)),
            theme.border_focus(),
            74,
            14,
        ),
        ModalState::RemoveShare { pen_slug, .. } => (
            format!(" Remove Local Share · {} ", sanitize_single_line(pen_slug)),
            theme.err(),
            70,
            11,
        ),
        ModalState::ComposeMessage { pen_slug, .. } => (
            format!(
                " Compose PO Box Message · {} ",
                sanitize_single_line(pen_slug)
            ),
            theme.border_focus(),
            74,
            13,
        ),
        ModalState::Help => (
            " hogman vt100 · Keybindings (lazygit layout) ".to_owned(),
            theme.border_focus(),
            76,
            19,
        ),
    };

    let popup = centered_rect(area, desired_w, desired_h);
    out.modal_rect = Some(popup);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Thick)
        .border_style(border_style)
        .title(Span::styled(title, border_style))
        .style(theme.base());
    let inner = block.inner(popup);
    frame.render_widget(block, popup);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let debouncing = state.is_confirm_debounced(now);
    let mut lines: Vec<Line<'_>> = Vec::new();
    let mut cursor_pos: Option<Position> = None;

    match modal {
        ModalState::OpenDoorConfig {
            door_kind,
            ttl_preset,
            max_drops,
            error,
            ..
        } => {
            let kind_desc = match door_kind {
                DoorKind::JoinPen => "JoinPen (owner)",
                DoorKind::AddOwnDevice => "AddOwnDevice (member — max_drops locked to 1)",
            };
            lines.push(kv_line("Kind:", kind_desc, theme.bright(), theme));
            let mut ttl_spans = vec![Span::styled(format!("{:<14}", "Duration:"), theme.dim())];
            for preset in DoorTtlPreset::ALL {
                let active = *ttl_preset == preset;
                ttl_spans.push(Span::styled(
                    format!(" [ {} ] ", preset.label()),
                    if active { theme.bar() } else { theme.dim() },
                ));
            }
            ttl_spans.push(Span::styled(" (←/→)", theme.dim()));
            lines.push(Line::from(ttl_spans));

            let drops_hint = match door_kind {
                DoorKind::JoinPen => "(1..=10, -/+ to adjust)",
                DoorKind::AddOwnDevice => "(locked to 1)",
            };
            lines.push(Line::from(vec![
                Span::styled(format!("{:<14}", "Max drops:"), theme.dim()),
                Span::styled(format!("{max_drops} "), theme.bright()),
                Span::styled(drops_hint, theme.dim()),
            ]));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Single-door policy: one open door per pen per device. Auto-closes on expiry/limit.",
                theme.dim(),
            )));
            if let Some(err) = error {
                lines.push(Line::from(Span::styled(
                    sanitize_single_line(err),
                    theme.err(),
                )));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(vec![
                Span::styled("[Enter]", theme.bar()),
                Span::styled(" Open Door   ", theme.base()),
                Span::styled("[Esc]", theme.dim()),
                Span::styled(" Cancel", theme.dim()),
            ]));
        }
        ModalState::OpenDoorAlreadyExists {
            pen_slug,
            door_id_hex,
            expires_at_unix,
        } => {
            let short_id: String = sanitize_single_line(door_id_hex).chars().take(12).collect();
            let rem = format_remaining_ttl(*expires_at_unix, crate::ops::unix_now_secs());
            lines.push(Line::from(Span::styled(
                format!(
                    "A shell-opened door ({short_id}…) is already live on '{}' ({rem}).",
                    sanitize_single_line(pen_slug)
                ),
                theme.warn(),
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Single-door policy allows one open door per pen per device.",
                theme.dim(),
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(vec![
                Span::styled("[c]", theme.warn()),
                Span::styled(" Close existing door & open new   ", theme.base()),
                Span::styled("[Esc]", theme.dim()),
                Span::styled(" Keep open", theme.dim()),
            ]));
        }
        ModalState::OpenDoorLive { .. } => unreachable!(),
        ModalState::ApproveKnock {
            handle,
            device_name,
            fingerprint,
            wants_host,
            sas_code,
            is_owner_handle_collision,
            input,
            error,
            ..
        } => {
            // Prominent double-framed `VERIFY CODE: X X X - X X X` box.
            let spaced_sas = format_spaced_sas(sas_code);
            let banner_body = format!("  VERIFY CODE:  {spaced_sas}  ");
            let box_inner_w = banner_body
                .chars()
                .count()
                .min(usize::from(inner.width).saturating_sub(2));
            let top_rule = format!("╔{}╗", "═".repeat(box_inner_w));
            let mid_text = format!("║{}║", truncate_chars(&banner_body, box_inner_w));
            let bot_rule = format!("╚{}╝", "═".repeat(box_inner_w));
            lines.push(
                Line::from(Span::styled(top_rule, theme.warn())).alignment(Alignment::Center),
            );
            lines.push(
                Line::from(Span::styled(mid_text, theme.banner())).alignment(Alignment::Center),
            );
            lines.push(
                Line::from(Span::styled(bot_rule, theme.warn())).alignment(Alignment::Center),
            );
            lines.push(
                Line::from(Span::styled(
                    "Compare with joining device — approve ONLY if identical",
                    theme.base(),
                ))
                .alignment(Alignment::Center),
            );
            lines.push(Line::from(""));
            lines.push(kv_line(
                "Handle:",
                format!("@{}", sanitize_single_line(handle)),
                theme.bright(),
                theme,
            ));
            lines.push(kv_line(
                "Device:",
                sanitize_single_line(device_name),
                theme.base(),
                theme,
            ));
            let (role_str, role_style) = if *is_owner_handle_collision {
                (
                    "[!OWN] OWNER-HANDLE collision (host forced OFF; Step 2 OWNER-HANDLE)",
                    theme.err(),
                )
            } else if *wants_host {
                (
                    "[SRV] SERVER — Step 2 exact SERVER token required",
                    theme.err(),
                )
            } else {
                ("[DEV] personal", theme.base())
            };
            lines.push(kv_line("Role:", role_str, role_style, theme));
            lines.push(kv_line(
                "Key ID:",
                sanitize_single_line(fingerprint),
                theme.bright(),
                theme,
            ));
            lines.push(Line::from(""));

            let prompt = if debouncing {
                "Wait 500ms... [y/N]: "
            } else {
                "Does code match? [y/N]: "
            };
            let line_y = inner.y.saturating_add(lines.len() as u16);
            let (input_line, pos) = render_modal_input_line(
                prompt,
                input,
                inner.x,
                line_y,
                inner.width,
                if debouncing {
                    theme.dim()
                } else {
                    theme.bright()
                },
                theme,
                true,
            );
            lines.push(input_line);
            cursor_pos = pos;
            if let Some(err) = error {
                lines.push(Line::from(Span::styled(
                    sanitize_single_line(err),
                    theme.err(),
                )));
            }
        }
        ModalState::ApproveEscalation {
            pen_slug,
            handle,
            device_name,
            fingerprint,
            required_token,
            backfill_only,
            input,
            error,
            ..
        } => {
            let h = sanitize_single_line(handle);
            let d = sanitize_single_line(device_name);
            let p = sanitize_single_line(pen_slug);
            if *required_token == "SERVER" {
                lines.push(Line::from(Span::styled(
                    format!("WARNING: @{h} / {d} requested [SRV] SERVER (host) access on '{p}'."),
                    theme.err(),
                )));
                lines.push(Line::from(Span::styled(
                    "Servers can publish shares and receive an auto-renewing 90-day host CertGrant.",
                    theme.base(),
                )));
            } else {
                let verb = if *backfill_only {
                    "directory backfill"
                } else {
                    "join request"
                };
                lines.push(Line::from(Span::styled(
                    format!(
                        "WARNING: {verb} for @{h} / {d} uses the owner's handle on '{p}'; host role forced OFF."
                    ),
                    theme.err(),
                )));
            }
            lines.push(kv_line(
                "Key ID:",
                sanitize_single_line(fingerprint),
                theme.bright(),
                theme,
            ));
            lines.push(Line::from(""));

            let prompt = if debouncing {
                format!("Wait 500ms... Type {required_token}: ")
            } else {
                format!("Type exact {required_token} + Enter: ")
            };
            let line_y = inner.y.saturating_add(lines.len() as u16);
            let (input_line, pos) = render_modal_input_line(
                &prompt,
                input,
                inner.x,
                line_y,
                inner.width,
                if debouncing { theme.dim() } else { theme.err() },
                theme,
                true,
            );
            lines.push(input_line);
            cursor_pos = pos;
            if let Some(err) = error {
                lines.push(Line::from(Span::styled(
                    sanitize_single_line(err),
                    theme.err(),
                )));
            }
        }
        ModalState::ApproveOwnerDeviceAdd {
            authoritative_handle,
            requester_device_name,
            new_device_name,
            fingerprint,
            input,
            error,
            ..
        } => {
            // NO SAS displayed for OwnerDeviceAdd (already verified by member's existing device).
            lines.push(kv_line(
                "Handle:",
                format!(
                    "@{} (authoritative directory handle)",
                    sanitize_single_line(authoritative_handle)
                ),
                theme.bright(),
                theme,
            ));
            lines.push(kv_line(
                "Requested via:",
                format!(
                    "{} (SAS already verified by member)",
                    sanitize_single_line(requester_device_name)
                ),
                theme.base(),
                theme,
            ));
            lines.push(kv_line(
                "New Device:",
                format!(
                    "{} ([DEV] personal only)",
                    sanitize_single_line(new_device_name)
                ),
                theme.base(),
                theme,
            ));
            lines.push(kv_line(
                "Key ID:",
                sanitize_single_line(fingerprint),
                theme.bright(),
                theme,
            ));
            lines.push(Line::from(""));
            let prompt = if debouncing {
                "Wait 500ms... [y/N]: "
            } else {
                "Approve this device? [y/N]: "
            };
            let line_y = inner.y.saturating_add(lines.len() as u16);
            let (input_line, pos) = render_modal_input_line(
                prompt,
                input,
                inner.x,
                line_y,
                inner.width,
                if debouncing {
                    theme.dim()
                } else {
                    theme.bright()
                },
                theme,
                true,
            );
            lines.push(input_line);
            cursor_pos = pos;
            if let Some(err) = error {
                lines.push(Line::from(Span::styled(
                    sanitize_single_line(err),
                    theme.err(),
                )));
            }
        }
        ModalState::ApproveBackfill {
            handle,
            device_name,
            fingerprint,
            is_owner_handle_collision,
            input,
            error,
            ..
        } => {
            lines.push(Line::from(Span::styled(
                "Device is already active in Layer-0 but missing its encrypted directory entry.",
                theme.base(),
            )));
            lines.push(kv_line(
                "Handle:",
                format!("@{}", sanitize_single_line(handle)),
                theme.bright(),
                theme,
            ));
            lines.push(kv_line(
                "Device:",
                sanitize_single_line(device_name),
                theme.base(),
                theme,
            ));
            lines.push(kv_line(
                "Key ID:",
                sanitize_single_line(fingerprint),
                theme.bright(),
                theme,
            ));
            if *is_owner_handle_collision {
                lines.push(Line::from(Span::styled(
                    "WARNING: uses owner's handle — host role forced OFF.",
                    theme.err(),
                )));
            }
            lines.push(Line::from(""));
            let prompt = if debouncing {
                "Wait 500ms... "
            } else if *is_owner_handle_collision {
                "Type exact OWNER-HANDLE + Enter: "
            } else {
                "Backfill directory entry? [y/N]: "
            };
            let line_y = inner.y.saturating_add(lines.len() as u16);
            let (input_line, pos) = render_modal_input_line(
                prompt,
                input,
                inner.x,
                line_y,
                inner.width,
                if debouncing {
                    theme.dim()
                } else if *is_owner_handle_collision {
                    theme.err()
                } else {
                    theme.bright()
                },
                theme,
                true,
            );
            lines.push(input_line);
            cursor_pos = pos;
            if let Some(err) = error {
                lines.push(Line::from(Span::styled(
                    sanitize_single_line(err),
                    theme.err(),
                )));
            }
        }
        ModalState::KickDevice {
            handle,
            device_name,
            fingerprint,
            is_host,
            is_owner_handle,
            require_exact_kick,
            input,
            error,
            ..
        } => {
            let role_tag = if *is_host { "[SRV]" } else { "[DEV]" };
            let own_tag = if *is_owner_handle {
                " [OWNER-HANDLE]"
            } else {
                ""
            };
            lines.push(kv_line(
                "Target:",
                format!(
                    "@{} / {} {role_tag}{own_tag}",
                    sanitize_single_line(handle),
                    sanitize_single_line(device_name)
                ),
                theme.bright(),
                theme,
            ));
            lines.push(kv_line(
                "Key ID:",
                sanitize_single_line(fingerprint),
                theme.base(),
                theme,
            ));
            lines.push(Line::from(""));
            let extra = if *is_host {
                " Hosted shares on this server will stop serving."
            } else {
                ""
            };
            lines.push(Line::from(Span::styled(
                format!(
                    "Appends irreversible Layer-0 RevokeDevice & rotates GMK immediately.{extra}"
                ),
                theme.err(),
            )));
            lines.push(Line::from(""));
            let prompt = if debouncing {
                "Wait 500ms... "
            } else if *require_exact_kick {
                "Type exact KICK + Enter: "
            } else {
                "Type y or KICK + Enter: "
            };
            let line_y = inner.y.saturating_add(lines.len() as u16);
            let (input_line, pos) = render_modal_input_line(
                prompt,
                input,
                inner.x,
                line_y,
                inner.width,
                if debouncing { theme.dim() } else { theme.err() },
                theme,
                true,
            );
            lines.push(input_line);
            cursor_pos = pos;
            if let Some(err) = error {
                lines.push(Line::from(Span::styled(
                    sanitize_single_line(err),
                    theme.err(),
                )));
            }
        }
        ModalState::NewShare {
            pen_slug,
            pen_apex,
            active_field,
            slug,
            target,
            display_name,
            error,
        } => {
            let slug_preview = {
                let s = slug.text.trim().to_ascii_lowercase();
                if s.is_empty() {
                    "<slug>".to_owned()
                } else {
                    sanitize_single_line(&s)
                }
            };
            let fqdn_preview = format!(
                "https://{slug_preview}--{}.{}",
                sanitize_single_line(pen_slug),
                sanitize_single_line(pen_apex)
            );

            let y0 = inner.y.saturating_add(lines.len() as u16);
            let (l0, p0) = render_modal_input_line(
                "Slug:         ",
                slug,
                inner.x,
                y0,
                inner.width,
                if *active_field == NewShareField::Slug {
                    theme.bright()
                } else {
                    theme.dim()
                },
                theme,
                *active_field == NewShareField::Slug,
            );
            lines.push(l0);
            if p0.is_some() {
                cursor_pos = p0;
            }
            lines.push(kv_line("Preview:", fqdn_preview, theme.ok(), theme));

            let y1 = inner.y.saturating_add(lines.len() as u16);
            let (l1, p1) = render_modal_input_line(
                "Target:       ",
                target,
                inner.x,
                y1,
                inner.width,
                if *active_field == NewShareField::Target {
                    theme.bright()
                } else {
                    theme.dim()
                },
                theme,
                *active_field == NewShareField::Target,
            );
            lines.push(l1);
            if p1.is_some() {
                cursor_pos = p1;
            }

            let y2 = inner.y.saturating_add(lines.len() as u16);
            let (l2, p2) = render_modal_input_line(
                "Display Name: ",
                display_name,
                inner.x,
                y2,
                inner.width,
                if *active_field == NewShareField::DisplayName {
                    theme.bright()
                } else {
                    theme.dim()
                },
                theme,
                *active_field == NewShareField::DisplayName,
            );
            lines.push(l2);
            if p2.is_some() {
                cursor_pos = p2;
            }

            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Target: http://127.0.0.1:PORT or /local/dir (game/folder flags on CLI `hogman share`).",
                theme.dim(),
            )));
            if let Some(err) = error {
                lines.push(Line::from(Span::styled(
                    sanitize_single_line(err),
                    theme.err(),
                )));
            }
            lines.push(Line::from(vec![
                Span::styled("[Tab]", theme.bright()),
                Span::styled(" Next field   ", theme.dim()),
                Span::styled("[Enter]", theme.bar()),
                Span::styled(" Publish   ", theme.base()),
                Span::styled("[Esc]", theme.dim()),
                Span::styled(" Cancel", theme.dim()),
            ]));
        }
        ModalState::RemoveShare {
            share_slug,
            fqdn,
            input,
            error,
            ..
        } => {
            lines.push(Line::from(Span::styled(
                format!(
                    "Unpublish '{}' ({}) from this host immediately?",
                    sanitize_single_line(share_slug),
                    sanitize_single_line(fqdn)
                ),
                theme.bright(),
            )));
            lines.push(Line::from(""));
            let prompt = if debouncing {
                "Wait 500ms... "
            } else {
                "Type y + Enter to remove: "
            };
            let line_y = inner.y.saturating_add(lines.len() as u16);
            let (input_line, pos) = render_modal_input_line(
                prompt,
                input,
                inner.x,
                line_y,
                inner.width,
                if debouncing { theme.dim() } else { theme.err() },
                theme,
                true,
            );
            lines.push(input_line);
            cursor_pos = pos;
            if let Some(err) = error {
                lines.push(Line::from(Span::styled(
                    sanitize_single_line(err),
                    theme.err(),
                )));
            }
        }
        ModalState::ComposeMessage {
            pen_slug,
            is_owner,
            mode,
            active_field,
            recipient,
            body,
            pinned,
            error,
        } => {
            let safe_pen = sanitize_single_line(pen_slug);
            lines.push(Line::from(vec![
                Span::styled(
                    " [ Direct (@handle) ] ",
                    if *mode == ComposeMode::Direct {
                        theme.bar()
                    } else {
                        theme.dim()
                    },
                ),
                Span::styled(" ", theme.base()),
                Span::styled(
                    format!(" [ #{safe_pen} Shout ] "),
                    if *mode == ComposeMode::Shout {
                        theme.bar()
                    } else {
                        theme.dim()
                    },
                ),
                Span::styled("  (Ctrl-T)", theme.dim()),
            ]));

            match mode {
                ComposeMode::Direct => {
                    let y0 = inner.y.saturating_add(lines.len() as u16);
                    let (l0, p0) = render_modal_input_line(
                        "To (@handle): ",
                        recipient,
                        inner.x,
                        y0,
                        inner.width,
                        if *active_field == ComposeField::Recipient {
                            theme.bright()
                        } else {
                            theme.dim()
                        },
                        theme,
                        *active_field == ComposeField::Recipient,
                    );
                    lines.push(l0);
                    if p0.is_some() {
                        cursor_pos = p0;
                    }
                }
                ComposeMode::Shout => {
                    if *is_owner {
                        let mark = if *pinned { "x" } else { " " };
                        lines.push(Line::from(Span::styled(
                            format!("[{mark}] Pin announcement (--pin)  (Ctrl-P)"),
                            if *pinned { theme.warn() } else { theme.dim() },
                        )));
                    } else {
                        lines.push(Line::from(Span::styled(
                            format!("To: #{safe_pen} (all pen members)"),
                            theme.dim(),
                        )));
                    }
                }
            }

            lines.push(Line::from(Span::styled(
                "Message (4 KiB cap; multi-line paste rejected):",
                theme.dim(),
            )));
            let body_active = *mode == ComposeMode::Shout || *active_field == ComposeField::Body;
            let yb = inner.y.saturating_add(lines.len() as u16);
            let (lb, pb) = render_modal_input_line(
                "> ",
                body,
                inner.x,
                yb,
                inner.width,
                if body_active {
                    theme.bright()
                } else {
                    theme.dim()
                },
                theme,
                body_active,
            );
            lines.push(lb);
            if pb.is_some() {
                cursor_pos = pb;
            }

            if let Some(err) = error {
                lines.push(Line::from(Span::styled(
                    sanitize_single_line(err),
                    theme.err(),
                )));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(vec![
                Span::styled("[Enter]", theme.bar()),
                Span::styled(" Send   ", theme.base()),
                Span::styled("[Ctrl-T]", theme.dim()),
                Span::styled(" Mode   ", theme.dim()),
                Span::styled("[Esc]", theme.dim()),
                Span::styled(" Cancel", theme.dim()),
            ]));
        }
        ModalState::Help => {
            let rows = [
                ("1-4 / Tab / S-Tab", "Focus left panels ([1]..[4])"),
                (
                    "j/k or ↑/↓, g/G",
                    "Move list selection (k is Up — never Kick)",
                ),
                ("[ / ]", "Switch right tab (Details / Messages / Activity)"),
                ("Ctrl-U/D, J/K, PgUp/Dn", "Scroll right pane"),
                ("o / c", "Open PO Box door (or key band) / Close door"),
                (
                    "a / Enter in [4]",
                    "Approve selected knock / device-add / backfill",
                ),
                ("x / d", "Kick device ([2]) / Remove local share ([3])"),
                ("n", "Publish new local share ([3], local hosts)"),
                ("m / s", "Compose Direct Message / #pen Shout"),
                ("y", "Copy allowlisted item via OSC 52 / local pbcopy"),
                ("r / D", "Sync pen + inbox + approvals / Run doctor"),
                (
                    "? / q / Ctrl-C",
                    "Toggle help / Exit cleanly (keeps open doors)",
                ),
            ];
            for (keys, desc) in rows {
                lines.push(Line::from(vec![
                    Span::styled(format!("{keys:<24}"), theme.bright()),
                    Span::styled(desc, theme.base()),
                ]));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Mouse capture is OFF: native terminal select/copy and Cmd+click OSC 8 links work.",
                theme.dim(),
            )));
            lines.push(Line::from(Span::styled(
                "Press [Esc] or [?] to close.",
                theme.dim(),
            )));
        }
    }

    frame.render_widget(
        Paragraph::new(lines)
            .style(theme.base())
            .wrap(Wrap { trim: false }),
        inner,
    );
    out.cursor_pos = cursor_pos;
}

/// Renders the full-width borderless `OpenDoorLive` band strictly at `x = 0` with ZERO left/right
/// side borders (`│`), so terminal drag-selection never captures box-drawing characters.
fn render_open_door_live_band(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &TuiState,
    pen_slug: &str,
    theme: &Theme,
    out: &mut RenderOutput,
) {
    let Some(door): Option<&ActiveDoorView> = state
        .active_door
        .as_ref()
        .filter(|d| d.pen_slug == pen_slug)
        .or(state.active_door.as_ref())
    else {
        return;
    };

    let key = sanitize_single_line(&door.door_code);
    let width = usize::from(area.width).max(1);
    let key_chunks: Vec<String> = if key.is_empty() {
        vec![String::new()]
    } else {
        key.chars()
            .collect::<Vec<char>>()
            .chunks(width)
            .map(|c| c.iter().collect::<String>())
            .collect()
    };
    let key_rows = u16::try_from(key_chunks.len()).unwrap_or(1);
    let desired_h = 6u16.saturating_add(key_rows).min(area.height);
    let band_y = area
        .y
        .saturating_add(area.height.saturating_sub(desired_h) / 2);
    // Strictly `x = 0` and full `area.width` with ZERO left/right borders!
    let band_rect = Rect::new(area.x, band_y, area.width, desired_h);
    out.modal_rect = Some(band_rect);

    frame.render_widget(Clear, band_rect);
    let block = Block::default()
        .borders(Borders::TOP | Borders::BOTTOM)
        .border_type(BorderType::Thick)
        .border_style(theme.warn())
        .style(theme.base());
    let inner = block.inner(band_rect);
    frame.render_widget(block, band_rect);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let role = sanitize_single_line(&door.role_label);
    let pen = sanitize_single_line(&door.pen_slug);
    let expires = sanitize_single_line(&door.expires_label);

    let mut lines: Vec<Line<'_>> = Vec::with_capacity(usize::from(inner.height));
    lines.push(Line::from(Span::styled(
        format!(
            "[DOOR OPEN · {role} · {pen} · {expires} · {}/{} drops]",
            door.knocks_count, door.max_knocks
        ),
        theme.banner(),
    )));
    lines.push(Line::from(vec![
        Span::styled("Joining device runs: ", theme.dim()),
        Span::styled("hogman knock", theme.bright()),
        Span::styled(" (paste key at prompt, or ", theme.dim()),
        Span::styled("hogman knock --stdin", theme.bright()),
        Span::styled(")", theme.dim()),
    ]));

    // Emit the 94-char `hgd1.` key starting at column `x = 0` with zero side padding or borders.
    for chunk in key_chunks {
        lines.push(Line::from(Span::styled(chunk, theme.bright())));
    }

    if area.width < DOOR_KEY_RECOMMENDED_COLS {
        lines.push(Line::from(Span::styled(
            "Terminal < 94 cols — press [y] to copy without wrap newlines",
            theme.warn(),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            "Width >= 94 cols — single unbroken line (drag-select or press [y] to copy)",
            theme.ok(),
        )));
    }

    lines.push(Line::from(vec![
        Span::styled("[y]", theme.bright()),
        Span::styled(" Copy key   ", theme.base()),
        Span::styled("[c]", theme.err()),
        Span::styled(" Close door   ", theme.base()),
        Span::styled("[Esc]", theme.dim()),
        Span::styled(" Keep open in background", theme.dim()),
    ]));

    frame.render_widget(Paragraph::new(lines).style(theme.base()), inner);
}

#[allow(clippy::too_many_arguments)]
fn render_modal_input_line<'a>(
    prompt: &str,
    input: &ModalInput,
    area_x: u16,
    line_y: u16,
    area_width: u16,
    prompt_style: Style,
    theme: &Theme,
    active: bool,
) -> (Line<'a>, Option<Position>) {
    let clean = sanitize_single_line(&input.text);
    let prompt_w = prompt.chars().count();
    let avail = usize::from(area_width).saturating_sub(prompt_w + 1);
    let cursor_chars = input.text[..input.cursor.min(input.text.len())]
        .chars()
        .count();
    let chars: Vec<char> = clean.chars().collect();
    let scroll_x = if avail == 0 {
        0
    } else {
        cursor_chars.saturating_sub(avail.saturating_sub(1))
    };
    let visible: String = chars.iter().skip(scroll_x).take(avail).collect();
    let input_style = if active { theme.banner() } else { theme.base() };
    let line = Line::from(vec![
        Span::styled(prompt.to_owned(), prompt_style),
        Span::styled(visible, input_style),
    ]);
    let pos = if active {
        let col = prompt_w.saturating_add(cursor_chars.saturating_sub(scroll_x));
        let max_x = area_x.saturating_add(area_width.saturating_sub(1));
        let cx = area_x
            .saturating_add(u16::try_from(col).unwrap_or(u16::MAX))
            .min(max_x);
        Some(Position::new(cx, line_y))
    } else {
        None
    };
    (line, pos)
}

fn centered_rect(area: Rect, desired_w: u16, desired_h: u16) -> Rect {
    let w = desired_w.min(area.width);
    let h = desired_h.min(area.height);
    let x = area.x.saturating_add(area.width.saturating_sub(w) / 2);
    let y = area.y.saturating_add(area.height.saturating_sub(h) / 2);
    Rect::new(x, y, w, h)
}

fn format_spaced_sas(sas: &str) -> String {
    sanitize_single_line(sas)
        .chars()
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

fn format_unix_hhmm(ts: i64) -> String {
    let secs = ts.rem_euclid(86_400);
    let hours = secs / 3_600;
    let mins = (secs % 3_600) / 60;
    format!("{hours:02}:{mins:02}")
}

fn format_bytes_brief(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_owned();
    }
    if max_chars == 1 {
        return "…".to_owned();
    }
    let mut out: String = s.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}
