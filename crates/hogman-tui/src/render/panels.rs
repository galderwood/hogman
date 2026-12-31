//! Left 4-panel accordion rail (`[1] Pens`, `[2] Members`, `[3] Shares`, `[4] Doors & Requests`)
//! and share status badge formatting.

use hogman_dag::{HostShareKind, StreamProto};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph};

use crate::daemon::AdminShareView;

use super::super::pobox_door::format_remaining_ttl;
use super::super::sanitize::sanitize_single_line;
use super::super::state::{DoorPanelRow, FocusPanel, MemberPanelRow, PendingRequestItem, TuiState};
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
        .constraints(heights.map(Constraint::Length))
        .split(area);
    for panel in FocusPanel::ALL {
        let rect = rows[panel.index()];
        if rect.height > 0 && rect.width > 0 {
            render_single_left_panel(frame, rect, panel, state, theme);
        }
    }
}

fn empty_state_line(has_error: bool, empty_msg: &'static str, theme: &Theme) -> Line<'static> {
    if has_error {
        Line::from(Span::styled("State unavailable", theme.err()))
    } else {
        Line::from(Span::styled(empty_msg, theme.dim()))
    }
}

#[allow(clippy::too_many_arguments)]
fn format_badge_row(
    marker: &str,
    badge: &str,
    badge_style: Style,
    label: &str,
    right: &str,
    right_style: Style,
    inner_w: usize,
    row_style: Style,
) -> Line<'static> {
    let right_w = display_width(right);
    let left_budget = inner_w.saturating_sub(right_w + usize::from(right_w > 0));
    let prefix = format!("{marker} {badge} ");
    let prefix_w = display_width(&prefix);
    let label_fit = truncate_to_width(label, left_budget.saturating_sub(prefix_w));
    let gap = inner_w.saturating_sub(prefix_w + display_width(&label_fit) + right_w);
    let mut spans = vec![
        Span::styled(format!("{marker} "), row_style),
        Span::styled(badge.to_owned(), badge_style),
        Span::styled(format!(" {label_fit}"), row_style),
    ];
    if gap > 0 {
        spans.push(Span::styled(" ".repeat(gap), row_style));
    }
    if !right.is_empty() {
        spans.push(Span::styled(right.to_owned(), right_style));
    }
    Line::from(spans).style(row_style)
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
    let sel_idx = (!panel_st.stale_disappeared && total > 0).then(|| {
        panel_st
            .selected_key
            .as_deref()
            .and_then(|k| keys.iter().position(|x| x == k))
            .unwrap_or_else(|| panel_st.selected_index.min(total - 1))
    });

    let title_label = match panel {
        FocusPanel::Pens => "Pens",
        FocusPanel::Members => "Members",
        FocusPanel::Shares => "Shares",
        FocusPanel::DoorsRequests => if area.width < 34 { "Doors/Reqs" } else { "Doors & Requests" },
    };
    let left_title = format!(" [{}] {title_label} ", panel.number());
    let right_title = if focused {
        format!(" [{}/{total}] ", sel_idx.map_or(0, |i| i + 1))
    } else if panel == FocusPanel::Members {
        format!(" ({}) ", state.member_groups().len())
    } else {
        format!(" ({total}) ")
    };

    let has_pending_alert = panel == FocusPanel::DoorsRequests
        && state.active_pen.as_deref().is_some_and(|s| state.pending_count_for_pen(s) > 0);
    let title_style = if focused { theme.title() } else { theme.dim() };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(if focused { BorderType::Thick } else { BorderType::Plain })
        .border_style(if focused { theme.border_focus() } else { theme.border() })
        .title_top(Line::from(Span::styled(left_title, title_style)).left_aligned())
        .title_top(
            Line::from(Span::styled(
                right_title,
                if has_pending_alert { theme.warn() } else { title_style },
            ))
            .right_aligned(),
        )
        .style(theme.base());
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let inner_w = usize::from(inner.width);
    let visible_h = usize::from(inner.height);
    let scroll_top = sel_idx.map_or(0, |idx| (idx + 1).saturating_sub(visible_h));
    let has_err = state.snapshot.state_error.is_some();
    let mut lines: Vec<Line<'static>> = Vec::with_capacity(visible_h);

    match panel {
        FocusPanel::Pens => {
            let pens = &state.snapshot.dashboard.pens;
            if pens.is_empty() {
                lines.push(empty_state_line(has_err, "(no pens)", theme));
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
                    let req_badge = if req_n > 0 { format!(" ({req_n})") } else { String::new() };
                    let unread_badge = if unread_n > 0 { format!(" ●{unread_n}") } else { String::new() };
                    let right = format!("[{status}]");
                    let right_w = display_width(&right);
                    let right_style = cell_style_on_row(status_style(&status, theme), is_sel, focused, row_style, theme);
                    let unread_style = cell_style_on_row(theme.warn(), is_sel, focused, row_style, theme);
                    let door_style = if has_door {
                        cell_style_on_row(theme.bright(), is_sel, focused, row_style, theme)
                    } else {
                        row_style
                    };

                    if right_w + 2 >= inner_w {
                        let fit = truncate_to_width(&format!("{marker}{door_dot} {slug}{req_badge}{unread_badge}"), inner_w);
                        let pad = inner_w.saturating_sub(display_width(&fit));
                        lines.push(Line::from(vec![Span::styled(fit, row_style), Span::styled(" ".repeat(pad), row_style)]).style(row_style));
                        continue;
                    }
                    let left_budget = inner_w - right_w - 1;
                    let prefix_w = display_width(marker) + display_width(door_dot) + 1;
                    let badges_w = display_width(&req_badge) + display_width(&unread_badge);
                    let slug_fit = truncate_to_width(&slug, left_budget.saturating_sub(prefix_w + badges_w));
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
                    if !unread_badge.is_empty() && used + display_width(&unread_badge) <= left_budget {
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
                lines.push(empty_state_line(has_err, "(no active members)", theme));
            } else {
                for (idx, row) in rows.iter().enumerate().skip(scroll_top).take(visible_h) {
                    let is_sel = sel_idx == Some(idx);
                    let row_style = row_highlight_style(is_sel, focused, theme);
                    let marker = if is_sel { ">" } else { " " };
                    let (left, right, right_base) = match row {
                        MemberPanelRow::Member(group) => {
                            let caret = if state.is_member_expanded(&group.handle) { "▾" } else { "▸" };
                            (
                                format!("{marker} {caret} @{}", sanitize_single_line(&group.handle)),
                                format!("({})", group.devices.len()),
                                theme.dim(),
                            )
                        }
                        MemberPanelRow::Device(dev) => (
                            format!(
                                "{marker}   {}{}",
                                sanitize_single_line(&dev.device_name),
                                if dev.is_this_device { "*" } else { "" }
                            ),
                            if dev.is_host { "[HOST]".to_owned() } else { String::new() },
                            theme.bright(),
                        ),
                    };
                    lines.push(format_two_col_row(
                        &left,
                        &right,
                        inner_w,
                        row_style,
                        cell_style_on_row(right_base, is_sel, focused, row_style, theme),
                    ));
                }
            }
        }
        FocusPanel::Shares => {
            let shares = state.active_pen_view().map(|p| p.shares.as_slice()).unwrap_or(&[]);
            if shares.is_empty() {
                lines.push(empty_state_line(has_err, "(no shares — n to add)", theme));
            } else {
                for (idx, share) in shares.iter().enumerate().skip(scroll_top).take(visible_h) {
                    let is_sel = sel_idx == Some(idx);
                    let row_style = row_highlight_style(is_sel, focused, theme);
                    let (badge, badge_base) = share_status_badge(share, theme);
                    lines.push(format_badge_row(
                        if is_sel { ">" } else { " " },
                        badge,
                        cell_style_on_row(badge_base, is_sel, focused, row_style, theme),
                        &sanitize_single_line(&share.share_slug),
                        if share.hosted_by_this_device { "" } else { "↗" },
                        cell_style_on_row(theme.dim(), is_sel, focused, row_style, theme),
                        inner_w,
                        row_style,
                    ));
                }
            }
        }
        FocusPanel::DoorsRequests => {
            let rows = state.door_panel_rows();
            if rows.is_empty() {
                lines.push(empty_state_line(has_err, "(no active pen)", theme));
            } else {
                let now_unix = crate::ops::unix_now_secs();
                for (idx, row) in rows.iter().enumerate().skip(scroll_top).take(visible_h) {
                    let is_sel = sel_idx == Some(idx);
                    let row_style = row_highlight_style(is_sel, focused, theme);
                    let marker = if is_sel { ">" } else { " " };
                    let dim_on_row = cell_style_on_row(theme.dim(), is_sel, focused, row_style, theme);
                    match row {
                        DoorPanelRow::LiveDoor(d) => {
                            let rem = sanitize_single_line(&d.expires_label);
                            let rem_short = rem.strip_suffix(" left").unwrap_or(&rem);
                            let (left, left_base) = if state.door_paused_vault_locked {
                                (format!("{marker}◐ DOOR PAUSED (vault locked) — U:resume"), theme.warn())
                            } else {
                                (format!("{marker}● DOOR OPEN · {rem_short}"), theme.bright())
                            };
                            lines.push(format_two_col_row(
                                &left,
                                &format!("{}/{}", d.knocks_count, d.max_knocks),
                                inner_w,
                                cell_style_on_row(left_base, is_sel, focused, row_style, theme),
                                dim_on_row,
                            ));
                        }
                        DoorPanelRow::PersistedDoor(d) => {
                            let rem = format_remaining_ttl(d.expires_at_unix, now_unix);
                            let rem_short = rem.strip_suffix(" left").unwrap_or(&rem);
                            lines.push(format_two_col_row(
                                &format!("{marker}◐ DOOR OPEN · {rem_short}"),
                                "(shell)",
                                inner_w,
                                cell_style_on_row(theme.warn(), is_sel, focused, row_style, theme),
                                dim_on_row,
                            ));
                        }
                        DoorPanelRow::NoDoor => {
                            lines.push(format_two_col_row(
                                &format!("{marker} (no door — o:open)"),
                                "",
                                inner_w,
                                dim_on_row,
                                dim_on_row,
                            ));
                        }
                        DoorPanelRow::Request(req) => {
                            // B1: STRICTLY NEVER include 6-digit SAS in passive list rows!
                            let (tag, label) = request_row_tag_and_label(req);
                            lines.push(format_badge_row(
                                marker,
                                tag,
                                cell_style_on_row(theme.warn(), is_sel, focused, row_style, theme),
                                &label,
                                "",
                                row_style,
                                inner_w,
                                row_style,
                            ));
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

fn request_row_tag_and_label(req: &PendingRequestItem) -> (&'static str, String) {
    match req {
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
                format!("@{} / {}{suffix}", sanitize_single_line(handle), sanitize_single_line(device_name)),
            )
        }
        PendingRequestItem::JoinBackfill { handle, device_name, .. } => (
            "[BFL]",
            format!("@{} / {}", sanitize_single_line(handle), sanitize_single_line(device_name)),
        ),
        PendingRequestItem::AddOwnDrop { device_name, .. } => ("[OWN]", sanitize_single_line(device_name)),
        PendingRequestItem::AddOwnBackfill { handle, device_name, .. } => (
            "[OBF]",
            format!("@{} / {}", sanitize_single_line(handle), sanitize_single_line(device_name)),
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
                sanitize_single_line(new_device_name)
            ),
        ),
    }
}

fn row_highlight_style(is_sel: bool, focused: bool, theme: &Theme) -> Style {
    if is_sel {
        if focused { theme.bar() } else { theme.selected_inactive() }
    } else {
        theme.base()
    }
}

fn cell_style_on_row(base: Style, is_sel: bool, focused: bool, row_style: Style, theme: &Theme) -> Style {
    if is_sel {
        if focused { row_style } else { theme.on_selected_inactive(base) }
    } else {
        base
    }
}

fn contains_ascii_word(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(needle) {
        let idx = start + rel;
        let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after = idx + needle.len();
        let after_ok = after == bytes.len() || !bytes[after].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

pub(super) fn share_status_badge(share: &AdminShareView, theme: &Theme) -> (&'static str, Style) {
    if share.kind == HostShareKind::Stream {
        return match share.stream_proto {
            Some(StreamProto::Udp) => ("[UDP]", theme.bright()),
            Some(StreamProto::TcpUdp) => ("[T+U]", theme.bright()),
            Some(StreamProto::Tcp) | None => ("[TCP]", theme.bright()),
        };
    }
    match share.cert_status.as_deref() {
        Some(raw) => {
            let lower = raw.trim().to_ascii_lowercase();
            // Check negative / error states FIRST so `"invalid"`, `"inactive"`, `"not ready"`,
            // `"not_valid"`, and `"validation_failed"` never render green `[TLS]` (`RX-11`).
            if [
                "invalid", "inactive", "not ready", "not_ready", "not valid", "not_valid", "err",
                "fail", "limit", "revok", "denied", "expired",
            ]
            .iter()
            .any(|tok| lower.contains(tok))
            {
                ("[ERR]", theme.err())
            } else if ["mint", "pending", "wait"].iter().any(|tok| lower.contains(tok)) {
                ("[MNT]", theme.warn())
            } else if ["ready", "valid", "active"]
                .iter()
                .any(|w| lower == *w || contains_ascii_word(&lower, w))
            {
                ("[TLS]", theme.ok())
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

#[cfg(test)]
mod tests {
    use super::share_status_badge;
    use crate::daemon::AdminShareView;
    use crate::theme::Theme;
    use hogman_dag::HostShareKind;

    fn sample_share(cert_status: Option<&str>) -> AdminShareView {
        AdminShareView {
            share_slug: "app".to_owned(),
            fqdn: "app--pen.pens.example".to_owned(),
            display_name: "App".to_owned(),
            kind: HostShareKind::Web,
            stream_proto: None,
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
