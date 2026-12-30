//! Left 4-panel accordion rail (`[1] Pens`, `[2] Members`, `[3] Shares`, `[4] Doors & Requests`)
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
use super::super::state::{
    DoorPanelRow, FocusPanel, MemberPanelRow, PendingRequestItem, TuiState,
    format_send_peer_label, format_transfer_bytes,
};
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
        FocusPanel::Members => "Members",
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
    } else if panel == FocusPanel::Members {
        format!(" ({}) ", state.member_groups().len())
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
                    let unread_n = state.unread_messages_for_pen(&pen.pen_slug);
                    let door_dot = if has_door { "●" } else { " " };
                    let req_badge = if req_n > 0 {
                        format!(" ({req_n})")
                    } else {
                        String::new()
                    };
                    let unread_badge = if unread_n > 0 {
                        format!(" ●{unread_n}")
                    } else {
                        String::new()
                    };
                    let right = format!("[{status}]");
                    let right_w = display_width(&right);
                    let right_style = cell_style_on_row(
                        status_style(&status, theme),
                        is_sel,
                        focused,
                        row_style,
                        theme,
                    );
                    let unread_style =
                        cell_style_on_row(theme.warn(), is_sel, focused, row_style, theme);
                    let door_style = if has_door {
                        cell_style_on_row(theme.bright(), is_sel, focused, row_style, theme)
                    } else {
                        row_style
                    };

                    if right_w + 2 >= inner_w {
                        let fallback =
                            format!("{marker}{door_dot} {slug}{req_badge}{unread_badge}");
                        let fit = truncate_to_width(&fallback, inner_w);
                        let pad = inner_w.saturating_sub(display_width(&fit));
                        lines.push(
                            Line::from(vec![
                                Span::styled(fit, row_style),
                                Span::styled(" ".repeat(pad), row_style),
                            ])
                            .style(row_style),
                        );
                        continue;
                    }

                    let left_budget = inner_w - right_w - 1;
                    let prefix_w = display_width(marker) + display_width(door_dot) + 1;
                    let badges_w = display_width(&req_badge) + display_width(&unread_badge);
                    let slug_budget = left_budget.saturating_sub(prefix_w + badges_w);
                    let slug_fit = truncate_to_width(&slug, slug_budget);

                    let mut spans = vec![
                        Span::styled(marker.to_owned(), row_style),
                        Span::styled(door_dot.to_owned(), door_style),
                        Span::styled(format!(" {slug_fit}"), row_style),
                    ];
                    let mut used = prefix_w + display_width(&slug_fit);
                    if !req_badge.is_empty() && used + display_width(&req_badge) <= left_budget {
                        used += display_width(&req_badge);
                        spans.push(Span::styled(req_badge, row_style));
                    }
                    if !unread_badge.is_empty()
                        && used + display_width(&unread_badge) <= left_budget
                    {
                        used += display_width(&unread_badge);
                        spans.push(Span::styled(unread_badge, unread_style));
                    }
                    let gap = inner_w.saturating_sub(used + right_w);
                    if gap > 0 {
                        spans.push(Span::styled(" ".repeat(gap), row_style));
                    }
                    spans.push(Span::styled(right, right_style));
                    lines.push(Line::from(spans).style(row_style));
                }
            }
        }
        FocusPanel::Members => {
            let rows = state.member_panel_rows();
            if rows.is_empty() {
                let empty_msg = if state.snapshot.state_error.is_some() {
                    "State unavailable"
                } else {
                    "(no active members)"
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
                for (idx, row) in rows.iter().enumerate().skip(scroll_top).take(visible_h) {
                    let is_sel = sel_idx == Some(idx);
                    let row_style = row_highlight_style(is_sel, focused, theme);
                    let marker = if is_sel { ">" } else { " " };
                    match row {
                        MemberPanelRow::Member(group) => {
                            let caret = if state.is_member_expanded(&group.handle) {
                                "▾"
                            } else {
                                "▸"
                            };
                            let handle = sanitize_single_line(&group.handle);
                            let left = format!("{marker} {caret} @{handle}");
                            let right = format!("({})", group.devices.len());
                            let right_style =
                                cell_style_on_row(theme.dim(), is_sel, focused, row_style, theme);
                            lines.push(format_two_col_row(
                                &left,
                                &right,
                                inner_w,
                                row_style,
                                right_style,
                            ));
                        }
                        MemberPanelRow::Device(dev) => {
                            let star = if dev.is_this_device { "*" } else { "" };
                            let dev_name = sanitize_single_line(&dev.device_name);
                            let left = format!("{marker}   {dev_name}{star}");
                            let right = if dev.is_host { "[HOST]" } else { "" };
                            let right_style = cell_style_on_row(
                                theme.bright(),
                                is_sel,
                                focused,
                                row_style,
                                theme,
                            );
                            lines.push(format_two_col_row(
                                &left,
                                right,
                                inner_w,
                                row_style,
                                right_style,
                            ));
                        }
                    }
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
                    let b_style = cell_style_on_row(badge_style, is_sel, focused, row_style, theme);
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
                            cell_style_on_row(theme.dim(), is_sel, focused, row_style, theme),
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
                            let left = if state.door_paused_vault_locked {
                                format!("{marker}◐ DOOR PAUSED (vault locked) — U:resume")
                            } else {
                                format!("{marker}● DOOR OPEN · {rem_short}")
                            };
                            let right = format!("{}/{}", d.knocks_count, d.max_knocks);
                            lines.push(format_two_col_row(
                                &left,
                                &right,
                                inner_w,
                                cell_style_on_row(
                                    if state.door_paused_vault_locked {
                                        theme.warn()
                                    } else {
                                        theme.bright()
                                    },
                                    is_sel,
                                    focused,
                                    row_style,
                                    theme,
                                ),
                                cell_style_on_row(theme.dim(), is_sel, focused, row_style, theme),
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
                                cell_style_on_row(theme.warn(), is_sel, focused, row_style, theme),
                                cell_style_on_row(theme.dim(), is_sel, focused, row_style, theme),
                            ));
                        }
                        DoorPanelRow::NoDoor => {
                            let text =
                                truncate_to_width(&format!("{marker} (no door — o:open)"), inner_w);
                            let pad = inner_w.saturating_sub(display_width(&text));
                            let style =
                                cell_style_on_row(theme.dim(), is_sel, focused, row_style, theme);
                            lines.push(
                                Line::from(vec![
                                    Span::styled(text, style),
                                    Span::styled(" ".repeat(pad), style),
                                ])
                                .style(style),
                            );
                        }
                        DoorPanelRow::Request(req) => {
                            // B1: STRICTLY NEVER include 6-digit SAS in passive list rows!
                            let (tag, label) = match req {
                                PendingRequestItem::JoinDrop {
                                    handle,
                                    device_name,
                                    wants_host,
                                    is_owner_handle_collision,
                                    pending_restore_member_id,
                                    ..
                                } => {
                                    let suffix = if pending_restore_member_id.is_some() {
                                        " [RESTORE]"
                                    } else if *is_owner_handle_collision {
                                        " [!OWN]"
                                    } else if *wants_host {
                                        " [HOST]"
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
                                PendingRequestItem::AddOwnBackfill {
                                    handle,
                                    device_name,
                                    ..
                                } => (
                                    "[OBF]",
                                    format!(
                                        "@{} / {}",
                                        sanitize_single_line(handle),
                                        sanitize_single_line(device_name),
                                    ),
                                ),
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
                                PendingRequestItem::IncomingSend {
                                    sender_handle,
                                    sender_device,
                                    root_name,
                                    total_bytes,
                                    ..
                                } => (
                                    "[SND]",
                                    format!(
                                        "{} · {} ({})",
                                        format_send_peer_label(sender_handle, sender_device),
                                        sanitize_single_line(root_name),
                                        format_transfer_bytes(*total_bytes),
                                    ),
                                ),
                            };
                            let prefix = format!("{marker} {tag} ");
                            let rem = inner_w.saturating_sub(display_width(&prefix));
                            let fit = truncate_to_width(&label, rem);
                            let used = display_width(&prefix) + display_width(&fit);
                            let pad = inner_w.saturating_sub(used);
                            let tag_style =
                                cell_style_on_row(theme.warn(), is_sel, focused, row_style, theme);
                            let mut spans = vec![
                                Span::styled(format!("{marker} "), row_style),
                                Span::styled(tag, tag_style),
                                Span::styled(format!(" {fit}"), row_style),
                            ];
                            if pad > 0 {
                                spans.push(Span::styled(" ".repeat(pad), row_style));
                            }
                            lines.push(Line::from(spans).style(row_style));
                        }
                        DoorPanelRow::ActiveTransfer(xfr) => {
                            let tag = "[XFR]";
                            let pct = xfr.percent();
                            let label = format!(
                                "{pct}% · {} ({}/{})",
                                sanitize_single_line(&xfr.root_name),
                                format_transfer_bytes(xfr.bytes_done),
                                format_transfer_bytes(xfr.total_bytes),
                            );
                            let prefix = format!("{marker} {tag} ");
                            let rem = inner_w.saturating_sub(display_width(&prefix));
                            let fit = truncate_to_width(&label, rem);
                            let used = display_width(&prefix) + display_width(&fit);
                            let pad = inner_w.saturating_sub(used);
                            let tag_style =
                                cell_style_on_row(theme.ok(), is_sel, focused, row_style, theme);
                            let mut spans = vec![
                                Span::styled(format!("{marker} "), row_style),
                                Span::styled(tag, tag_style),
                                Span::styled(format!(" {fit}"), row_style),
                            ];
                            if pad > 0 {
                                spans.push(Span::styled(" ".repeat(pad), row_style));
                            }
                            lines.push(Line::from(spans).style(row_style));
                        }
                    }
                }
                if state.active_pen_approvals_vault_locked() && lines.len() < visible_h {
                    let banner = truncate_to_width(
                        "  Vault locked — press U to check owner requests / door knocks",
                        inner_w,
                    );
                    lines.push(Line::from(Span::styled(banner, theme.warn())));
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

fn cell_style_on_row(
    base: Style,
    is_sel: bool,
    focused: bool,
    row_style: Style,
    theme: &Theme,
) -> Style {
    if is_sel {
        if focused {
            row_style
        } else {
            theme.on_selected_inactive(base)
        }
    } else {
        base
    }
}

fn contains_ascii_word(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let nlen = needle.len();
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(needle) {
        let idx = start + rel;
        let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after = idx + nlen;
        let after_ok = after == bytes.len() || !bytes[after].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

pub(super) fn share_status_badge(share: &AdminShareView, theme: &Theme) -> (&'static str, Style) {
    match share.kind {
        HostShareKind::Stream => return ("[STR]", theme.bright()),
        HostShareKind::Game => {
            return match share.game_proto {
                Some(GameProtocol::Tcp) => ("[TCP]", theme.bright()),
                Some(GameProtocol::Udp) => ("[UDP]", theme.bright()),
                Some(GameProtocol::TcpUdp) | None => ("[T+U]", theme.bright()),
            };
        }
        HostShareKind::Web | HostShareKind::Folder => {}
    }
    match share.cert_status.as_deref() {
        Some(raw) => {
            let lower = raw.trim().to_ascii_lowercase();
            // Check negative / error states FIRST so `"invalid"`, `"inactive"`, `"not ready"`,
            // `"not_valid"`, and `"validation_failed"` never render green `[TLS]` (`RX-11`).
            if lower.contains("invalid")
                || lower.contains("inactive")
                || lower.contains("not ready")
                || lower.contains("not_ready")
                || lower.contains("not valid")
                || lower.contains("not_valid")
                || lower.contains("err")
                || lower.contains("fail")
                || lower.contains("limit")
                || lower.contains("revok")
                || lower.contains("denied")
                || lower.contains("expired")
            {
                ("[ERR]", theme.err())
            } else if lower.contains("mint") || lower.contains("pending") || lower.contains("wait")
            {
                ("[MNT]", theme.warn())
            } else if matches!(lower.as_str(), "ready" | "valid" | "active")
                || contains_ascii_word(&lower, "ready")
                || contains_ascii_word(&lower, "valid")
                || contains_ascii_word(&lower, "active")
            {
                ("[TLS]", theme.ok())
            } else {
                match share.kind {
                    HostShareKind::Folder => ("[DIR]", theme.base()),
                    HostShareKind::Web => ("[WEB]", theme.base()),
                    HostShareKind::Game | HostShareKind::Stream => unreachable!(),
                }
            }
        }
        None => match share.kind {
            HostShareKind::Folder => ("[DIR]", theme.dim()),
            HostShareKind::Web => ("[---]", theme.dim()),
            HostShareKind::Game | HostShareKind::Stream => unreachable!(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::share_status_badge;
    use crate::daemon::AdminShareView;
    use crate::tui::theme::Theme;
    use hogman_dag::HostShareKind;

    fn sample_share(cert_status: Option<&str>) -> AdminShareView {
        AdminShareView {
            share_slug: "app".to_owned(),
            fqdn: "app--pen.pens.example".to_owned(),
            display_name: "App".to_owned(),
            kind: HostShareKind::Web,
            game_proto: None,
            default_port: None,
            stream_http_identity: false,
            stream_allow_relay: false,
            host_pubkey_hex: String::new(),
            host_device_name: "host".to_owned(),
            hosted_by_this_device: true,
            upstream_target: None,
            cert_status: cert_status.map(str::to_owned),
        }
    }

    #[test]
    fn rx11_share_status_badge_never_marks_negative_states_green_tls() {
        let theme = Theme::amber();

        for neg in [
            "invalid",
            "INVALID",
            "inactive",
            "not ready",
            "not_ready",
            "validation_failed",
            "not_valid",
            "not valid",
            "expired",
            "revoked",
            "rate_limited",
            "error: dns timeout",
        ] {
            let (badge, style) = share_status_badge(&sample_share(Some(neg)), &theme);
            assert_eq!(
                badge, "[ERR]",
                "negative cert_status {neg:?} must render [ERR], got {badge}"
            );
            assert_eq!(style, theme.err());
        }

        for pos in ["ready", "Ready", "valid", "active", "cert ready"] {
            let (badge, style) = share_status_badge(&sample_share(Some(pos)), &theme);
            assert_eq!(
                badge, "[TLS]",
                "positive cert_status {pos:?} must render [TLS], got {badge}"
            );
            assert_eq!(style, theme.ok());
        }

        let (mint_badge, mint_style) = share_status_badge(&sample_share(Some("minting")), &theme);
        assert_eq!(mint_badge, "[MNT]");
        assert_eq!(mint_style, theme.warn());
    }
}
