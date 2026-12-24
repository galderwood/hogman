//! Left 4-panel accordion rail (`[1] Pens`, `[2] Devices`, `[3] Shares`, `[4] Doors & Requests`)
//! and share status badge formatting.

use hogman_dag::{GameProtocol, HostShareKind};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph};

use crate::daemon::AdminShareView;

use super::super::pobox_door::format_remaining_ttl;
use super::super::sanitize::sanitize_single_line;
use super::super::state::{DoorPanelRow, FocusPanel, PendingRequestItem, TuiState};
use super::super::theme::Theme;
use super::{
    compute_accordion_heights, display_width, format_two_col_row, status_style, truncate_to_width,
};

pub(super) fn render_left_accordion(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &TuiState,
    theme: &Theme,
) {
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

pub(super) fn render_single_left_panel(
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

    let mut lines: Vec<Line<'static>> = Vec::with_capacity(visible_h);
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
                    let right_w = display_width(remote_mark);
                    let left_budget = inner_w.saturating_sub(right_w + usize::from(right_w > 0));
                    let prefix = format!("{marker} {badge} ");
                    let prefix_w = display_width(&prefix);
                    let slug_budget = left_budget.saturating_sub(prefix_w);
                    let slug_fit = truncate_to_width(&slug, slug_budget);
                    let used = prefix_w + display_width(&slug_fit);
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
                            let right = if d.max_knocks == 1 {
                                format!("({}/1)", d.knocks_count)
                            } else {
                                format!("({}/{} buf)", d.knocks_count, d.max_knocks)
                            };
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
                            let text = truncate_to_width(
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
                            let rem = inner_w.saturating_sub(display_width(&prefix));
                            let fit = truncate_to_width(&label, rem);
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

pub(super) fn share_status_badge(share: &AdminShareView, theme: &Theme) -> (&'static str, Style) {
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
