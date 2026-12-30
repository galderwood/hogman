//! Right main pane renderer (`Details`, `Messages`, `Activity`) with hanging-indent
//! pre-wrapping, horizontal breathing room, scroll indicators, MUD-style newest-at-bottom
//! `Messages`, and exact post-draw OSC 8 hyperlink placement.

use hogman_dag::{GameProtocol, HostShareKind};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Padding, Paragraph};

use crate::daemon::{
    AdminAgentResultView, AdminInboxMessageView, AdminMemberView, AdminPenView,
    AdminSealedSecretView, AdminShareView,
};
use crate::client_state::SentDmEntry;

use super::super::config::Vt100TimeFormat;
use super::super::osc8::{Osc8Link, build_validated_share_https_url};
use super::super::pobox_door::format_remaining_ttl;
use super::super::sanitize::sanitize_single_line;
use super::super::state::{
    DoorPanelRow, FocusPanel, LogLevel, MemberGroupView, MemberPanelRow, PendingRequestItem,
    RightTab, TuiState, format_send_peer_label, format_transfer_bytes,
};
use super::super::theme::Theme;
use super::panels::share_status_badge;
use super::{
    RenderOutput, abbreviate_hex, display_width, format_unix_hhmm, kv_hanging_indent, kv_line,
    missing_time_placeholder, status_style, time_display_width, wrap_annotated_lines_with_offsets,
};

struct PendingOsc8Candidate {
    line_index: usize,
    x_offset: u16,
    url: String,
    style: Style,
}

type AnnotatedLine = (Line<'static>, usize);

const fn activity_gutter_width(time_format: Vt100TimeFormat) -> usize {
    // "<ts> " + "<BADGE:4>" + "  "
    time_display_width(time_format) + 7
}

const fn message_gutter_width(time_format: Vt100TimeFormat) -> usize {
    // "<ts>  " + "<KIND:8>"
    time_display_width(time_format) + 10
}

const fn notice_gutter_width(time_format: Vt100TimeFormat) -> usize {
    // "<ts>  "
    time_display_width(time_format) + 2
}

fn kv_row(
    label: &'static str,
    value: impl Into<String>,
    value_style: Style,
    theme: &Theme,
) -> AnnotatedLine {
    (
        kv_line(label, value, value_style, theme),
        kv_hanging_indent(label),
    )
}

pub(super) fn render_right_pane(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &TuiState,
    theme: &Theme,
    out: &mut RenderOutput,
) {
    let active_unread = state.active_pen_unread_messages();
    let details_lbl = " Details ";
    let messages_lbl = if active_unread > 0 {
        format!(" Messages({active_unread}) ")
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
            tab_style(RightTab::Messages, active_unread > 0),
        ),
        Span::styled(" ", theme.base()),
        Span::styled(
            activity_lbl,
            tab_style(RightTab::Activity, state.unread_activity_warn),
        ),
        Span::styled(" ", theme.base()),
    ]);

    let padding = if area.width >= 10 {
        Padding::horizontal(1)
    } else {
        Padding::ZERO
    };
    let inner = Block::default()
        .borders(Borders::ALL)
        .padding(padding)
        .inner(area);
    let inner_width = inner.width;
    let inner_height = inner.height;
    let wrap_w = usize::from(inner_width).max(1);

    // Optional pinned-shout header anchored at top of `Messages` above a horizontal rule.
    let (pinned_wrapped, lines, osc8_candidates): (
        Vec<Line<'static>>,
        Vec<AnnotatedLine>,
        Vec<PendingOsc8Candidate>,
    ) = match state.right_tab {
        RightTab::Details => {
            let (dlines, cands) = build_details_lines(state, theme, inner_width);
            (Vec::new(), dlines, cands)
        }
        RightTab::Messages => {
            let (pinned_lines, stream_lines) = build_messages_lines(state, theme, inner_width);
            let (wrapped_pin, _) = wrap_annotated_lines_with_offsets(pinned_lines, wrap_w);
            if !wrapped_pin.is_empty()
                && usize::from(inner_height) >= wrapped_pin.len().saturating_add(3)
            {
                (wrapped_pin, stream_lines, Vec::new())
            } else {
                // Tiny viewport fallback: keep pinned banner inline so stream never collapses.
                let mut combined: Vec<AnnotatedLine> =
                    wrapped_pin.into_iter().map(|l| (l, 0)).collect();
                combined.extend(stream_lines);
                (Vec::new(), combined, Vec::new())
            }
        }
        RightTab::Activity => (Vec::new(), build_activity_lines(state, theme), Vec::new()),
    };

    // Deterministically word-wrap BEFORE rendering and render Paragraph WITHOUT `.wrap(...)` so
    // `total_rows`, `max_scroll`, and `osc8_candidate`'s visual row match the rendered cells 1:1.
    let (wrapped_lines, line_starts) = wrap_annotated_lines_with_offsets(lines, wrap_w);
    let pinned_h = u16::try_from(pinned_wrapped.len()).unwrap_or(0);
    let stream_area = Rect::new(
        inner.x,
        inner.y.saturating_add(pinned_h),
        inner.width,
        inner.height.saturating_sub(pinned_h),
    );
    let total_rows = wrapped_lines.len();
    let visible_rows = usize::from(stream_area.height);
    let max_scroll = total_rows.saturating_sub(visible_rows);
    out.right_max_scroll = max_scroll;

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

    let right_indicator = if paused
        && max_scroll > 0
        && matches!(state.right_tab, RightTab::Messages | RightTab::Activity)
    {
        Span::styled(" [PAUSED · ↓ new] ", theme.warn())
    } else if max_scroll > 0 {
        if matches!(state.right_tab, RightTab::Messages | RightTab::Activity) && raw_scroll == 0 {
            Span::styled(" ↓ bottom ", theme.dim())
        } else {
            let pct = top_row
                .saturating_mul(100)
                .checked_div(max_scroll)
                .unwrap_or(100)
                .min(100);
            Span::styled(format!(" ↑↓ {pct}% "), theme.dim())
        }
    } else {
        Span::styled(" ←/→:tabs ", theme.dim())
    };

    let mut block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Plain)
        .border_style(theme.border())
        .padding(padding)
        .title_top(title_line.left_aligned())
        .title_top(Line::from(right_indicator).right_aligned())
        .style(theme.base());

    if max_scroll > 0 && visible_rows > 0 {
        let start_line = top_row + 1;
        let end_line = top_row.saturating_add(visible_rows).min(total_rows);
        let bottom_hint = if area.width >= 48 {
            Line::from(vec![
                Span::styled(" ↑↓ ", if paused { theme.warn() } else { theme.dim() }),
                Span::styled(
                    format!("{start_line}-{end_line}/{total_rows} · Shift+K/J "),
                    theme.dim(),
                ),
            ])
        } else {
            Line::from(Span::styled(
                format!(" ↑↓ {start_line}-{end_line}/{total_rows} "),
                if paused { theme.warn() } else { theme.dim() },
            ))
        };
        block = block.title_bottom(bottom_hint.right_aligned());
    }

    debug_assert_eq!(block.inner(area), inner);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    if !pinned_wrapped.is_empty() {
        let pin_area = Rect::new(inner.x, inner.y, inner.width, pinned_h);
        frame.render_widget(Paragraph::new(pinned_wrapped).style(theme.base()), pin_area);
    }

    if stream_area.width == 0 || stream_area.height == 0 {
        return;
    }

    // Emit post-draw OSC 8 links ONLY when each validated URL fits un-truncated on a single
    // rendered row inside the visible scrolled viewport of `stream_area`.
    for cand in osc8_candidates {
        let end_x = usize::from(cand.x_offset).saturating_add(cand.url.len());
        if end_x <= usize::from(stream_area.width) && cand.line_index < line_starts.len() {
            let visual_row = line_starts[cand.line_index];
            let next_row = line_starts
                .get(cand.line_index + 1)
                .copied()
                .unwrap_or(total_rows);
            if next_row == visual_row.saturating_add(1)
                && visual_row >= top_row
                && visual_row < top_row.saturating_add(visible_rows)
            {
                let dy = (visual_row - top_row) as u16;
                out.links.push(Osc8Link {
                    x: stream_area.x.saturating_add(cand.x_offset),
                    y: stream_area.y.saturating_add(dy),
                    label: cand.url.clone(),
                    url: cand.url,
                    style: cand.style,
                });
            }
        }
    }

    let scroll_y = u16::try_from(top_row).unwrap_or(u16::MAX);
    let para = Paragraph::new(wrapped_lines)
        .style(theme.base())
        .scroll((scroll_y, 0));
    frame.render_widget(para, stream_area);
}

fn build_details_lines(
    state: &TuiState,
    theme: &Theme,
    inner_width: u16,
) -> (Vec<AnnotatedLine>, Vec<PendingOsc8Candidate>) {
    let mut lines: Vec<AnnotatedLine> = Vec::new();

    if let Some(ref err) = state.snapshot.state_error {
        lines.push((Line::from(Span::styled("State Error", theme.err())), 0));
        lines.push((Line::from(""), 0));
        lines.push((
            Line::from(Span::styled(
                format!("Failed loading local state: {}", sanitize_single_line(err)),
                theme.err_text(),
            )),
            0,
        ));
        lines.push((
            Line::from(vec![
                Span::styled("[D]", theme.bright()),
                Span::styled(
                    " run hogman doctor, or run `hogman doctor --reset-state` in your shell.",
                    theme.warn_text(),
                ),
            ]),
            2,
        ));
        lines.push((
            Line::from(Span::styled(
                "(Backs up unreadable client_state.json while preserving your keys/ directory.)",
                theme.dim(),
            )),
            0,
        ));
        return (lines, Vec::new());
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
        lines.push((
            Line::from(vec![
                Span::styled("Diagnostics Warning: ", theme.warn()),
                Span::styled(format!("{first}{suffix}"), theme.warn_text()),
            ]),
            2,
        ));
        lines.push((Line::from(""), 0));
    }

    let Some(pen) = state.active_pen_view() else {
        lines.push((
            Line::from(Span::styled(
                "No pens found in local state. Run `hogman init` or `hogman knock` in your shell.",
                theme.dim(),
            )),
            0,
        ));
        return (lines, Vec::new());
    };

    match state.focus {
        FocusPanel::Pens => {
            let osc8 = append_pen_overview_lines(&mut lines, state, pen, theme, inner_width);
            (lines, osc8)
        }
        FocusPanel::Members => {
            match state.selected_member_row() {
                Ok(Some(MemberPanelRow::Member(group))) => {
                    append_member_inspector_lines(&mut lines, state, &group, theme)
                }
                Ok(Some(MemberPanelRow::Device(dev))) => {
                    append_device_inspector_lines(&mut lines, pen, &dev, theme)
                }
                Ok(None) => lines.push((
                    Line::from(Span::styled("No active members in this pen.", theme.dim())),
                    0,
                )),
                Err(_) => lines.push((
                    Line::from(Span::styled(
                        "Selection changed after refresh — move with j/k to pick a member.",
                        theme.warn_text(),
                    )),
                    0,
                )),
            }
            (lines, Vec::new())
        }
        FocusPanel::Shares => {
            let osc8 = match state.selected_share() {
                Ok(Some(share)) => {
                    append_share_inspector_lines(&mut lines, pen, share, theme, inner_width)
                }
                Ok(None) => {
                    lines.push((
                        Line::from(vec![
                            Span::styled("No shares published. Press ", theme.dim()),
                            Span::styled("[n]", theme.bright()),
                            Span::styled(" to publish a local share.", theme.dim()),
                        ]),
                        0,
                    ));
                    None
                }
                Err(_) => {
                    lines.push((
                        Line::from(Span::styled(
                            "Selection changed after refresh — move with j/k to pick a share.",
                            theme.warn_text(),
                        )),
                        0,
                    ));
                    None
                }
            };
            (lines, osc8.into_iter().collect())
        }
        FocusPanel::DoorsRequests => {
            match state.selected_door_row() {
                Ok(Some(row)) => append_door_inspector_lines(&mut lines, pen, &row, theme),
                Ok(None) => lines.push((
                    Line::from(Span::styled(
                        "No open doors or pending requests.",
                        theme.dim(),
                    )),
                    0,
                )),
                Err(_) => lines.push((
                    Line::from(Span::styled(
                        "Selection changed after refresh — move with j/k to pick a row.",
                        theme.warn_text(),
                    )),
                    0,
                )),
            }
            (lines, Vec::new())
        }
    }
}

fn append_pen_overview_lines(
    lines: &mut Vec<AnnotatedLine>,
    state: &TuiState,
    pen: &AdminPenView,
    theme: &Theme,
    inner_width: u16,
) -> Vec<PendingOsc8Candidate> {
    let pen_name = sanitize_single_line(&pen.pen_name);
    let pen_slug = sanitize_single_line(&pen.pen_slug);
    let pen_apex = sanitize_single_line(&pen.pen_apex);
    let pen_status = sanitize_single_line(&pen.status);

    lines.push((
        Line::from(Span::styled(
            format!("Pen Overview · {pen_name} ({pen_slug})"),
            theme.title(),
        )),
        0,
    ));
    lines.push((Line::from(""), 0));
    lines.push(kv_row("Apex:", pen_apex, theme.base(), theme));
    lines.push(kv_row(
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
    lines.push(kv_row(
        "Local Role:",
        role_str,
        if pen.local_is_owner {
            theme.bright()
        } else {
            theme.base()
        },
        theme,
    ));
    lines.push(kv_row(
        "Authority:",
        format!(
            "seq {} · owner epoch {} · GMK epoch {}",
            pen.head_seq, pen.owner_epoch, pen.gmk_epoch
        ),
        theme.base(),
        theme,
    ));
    let proxy_str = match pen.proxy_port {
        Some(port) => format!("127.0.0.1:{port} (per-pen PQ SNI proxy)"),
        None => "offline".to_owned(),
    };
    lines.push(kv_row(
        "Blind Proxy:",
        proxy_str,
        if pen.proxy_port.is_some() {
            theme.ok()
        } else {
            theme.dim()
        },
        theme,
    ));

    let (daemon_text, daemon_style) = match state.snapshot.services.daemon.as_ref() {
        Some(s) if s.running => (
            match s.pid {
                Some(pid) => format!("OK (pid {pid})"),
                None => "OK".to_owned(),
            },
            theme.ok(),
        ),
        Some(s) if s.installed => ("stopped".to_owned(), theme.warn_text()),
        _ if state.snapshot.daemon_running => ("OK (socket ready)".to_owned(), theme.ok()),
        _ => ("offline".to_owned(), theme.warn_text()),
    };
    lines.push(kv_row("Daemon:", daemon_text, daemon_style, theme));

    if let Some(legacy) = state
        .snapshot
        .services
        .legacy_hostd
        .as_ref()
        .filter(|s| s.installed || s.running)
    {
        let hostd_text = if legacy.running {
            match legacy.pid {
                Some(pid) => {
                    format!("legacy running (pid {pid}) — run `hogman service install` to retire")
                }
                None => "legacy running — run `hogman service install` to retire".to_owned(),
            }
        } else {
            "legacy installed — run `hogman service uninstall --hostd`".to_owned()
        };
        lines.push(kv_row(
            "Legacy Hostd:",
            hostd_text,
            theme.warn_text(),
            theme,
        ));
    }

    let pending_n = state.pending_count_for_pen(&pen.pen_slug);
    lines.push(kv_row(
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

    let mut osc8_candidates = Vec::new();
    if !pen.shares.is_empty() {
        lines.push((Line::from(""), 0));
        lines.push((
            Line::from(Span::styled(
                format!("Shares ({}):", pen.shares.len()),
                theme.dim(),
            )),
            0,
        ));
        let slug_width = pen
            .shares
            .iter()
            .map(|s| display_width(&sanitize_single_line(&s.share_slug)))
            .max()
            .unwrap_or(0)
            .clamp(1, 20);
        let link_style = theme.ok().add_modifier(Modifier::UNDERLINED);
        for share in &pen.shares {
            let slug = sanitize_single_line(&share.share_slug);
            let pad = slug_width.saturating_sub(display_width(&slug));
            let prefix = format!("  {slug}{}  ", " ".repeat(pad));
            match share.kind {
                HostShareKind::Web | HostShareKind::Folder => {
                    if let Some(url) = build_validated_share_https_url(&share.fqdn) {
                        let line_idx = lines.len();
                        lines.push((
                            Line::from(vec![
                                Span::styled(prefix.clone(), theme.bright()),
                                Span::styled(url.clone(), link_style),
                            ]),
                            4,
                        ));
                        if let Ok(x_offset) = u16::try_from(display_width(&prefix))
                            && usize::from(x_offset).saturating_add(url.len())
                                <= usize::from(inner_width)
                        {
                            osc8_candidates.push(PendingOsc8Candidate {
                                line_index: line_idx,
                                x_offset,
                                url,
                                style: link_style,
                            });
                        }
                    } else {
                        lines.push((
                            Line::from(vec![
                                Span::styled(prefix, theme.bright()),
                                Span::styled(sanitize_single_line(&share.fqdn), theme.base()),
                            ]),
                            4,
                        ));
                    }
                }
                HostShareKind::Game | HostShareKind::Stream => {
                    // NEVER emit an https:// URL or OSC 8 link for listeners.
                    let multi_host = pen
                        .shares
                        .iter()
                        .filter(|s| {
                            matches!(s.kind, HostShareKind::Stream | HostShareKind::Game)
                                && s.share_slug == share.share_slug
                        })
                        .count()
                        > 1;
                    let cmd = if multi_host && !share.host_pubkey_hex.is_empty() {
                        format!(
                            "hogman connect --pen {pen_slug} {slug} --peer {}",
                            sanitize_single_line(&share.host_pubkey_hex)
                        )
                    } else {
                        format!("hogman connect --pen {pen_slug} {slug}")
                    };
                    lines.push((
                        Line::from(vec![
                            Span::styled(prefix, theme.bright()),
                            Span::styled(cmd, theme.base()),
                        ]),
                        4,
                    ));
                }
            }
        }
    }

    if let Some(delete_at) = pen.delete_at_unix {
        let rem = format_remaining_ttl(delete_at, crate::ops::unix_now_secs());
        lines.push((Line::from(""), 0));
        lines.push((
            Line::from(vec![
                Span::styled("PENDING DELETE ", theme.err()),
                Span::styled(
                    format!("({rem}) — cancel with `hogman pen cancel-delete {pen_slug}`."),
                    theme.err_text(),
                ),
            ]),
            2,
        ));
    }

    if pen.local_is_owner && pen.self_revokes_since_gmk_rotation > 0 {
        lines.push((Line::from(""), 0));
        lines.push((
            Line::from(vec![
                Span::styled("GMK NOTICE: ", theme.warn()),
                Span::styled(
                    format!(
                        "{} device(s) left via self-revoke since last GMK rotation (GMK epoch {}).",
                        pen.self_revokes_since_gmk_rotation, pen.gmk_epoch
                    ),
                    theme.warn_text(),
                ),
            ]),
            2,
        ));
    }

    if !pen.expiring_cert_grants.is_empty() {
        lines.push((Line::from(""), 0));
        lines.push((
            Line::from(Span::styled(
                format!(
                    "Expiring Host CertGrants ({}):",
                    pen.expiring_cert_grants.len()
                ),
                theme.warn(),
            )),
            0,
        ));
        for g in &pen.expiring_cert_grants {
            let days = (g.remaining_secs.max(0) + 43_199) / 86_400;
            let host_short = abbreviate_hex(&g.host_pubkey_hex, 8, 4);
            lines.push((
                Line::from(Span::styled(
                    format!(
                        "  host {host_short} ({}) — ~{days}d left",
                        sanitize_single_line(&g.scope)
                    ),
                    theme.warn_text(),
                )),
                2,
            ));
        }
    }

    if !pen.auto_renew_audit.is_empty() {
        lines.push((Line::from(""), 0));
        lines.push((
            Line::from(Span::styled(
                format!("Recent Auto-Renewals ({}):", pen.auto_renew_audit.len()),
                theme.dim(),
            )),
            0,
        ));
        for entry in pen.auto_renew_audit.iter().rev().take(3) {
            let host_short = abbreviate_hex(&entry.host_pubkey_hex, 8, 4);
            lines.push((
                Line::from(Span::styled(
                    format!(
                        "  host {host_short} ({}) renewed",
                        sanitize_single_line(&entry.scope)
                    ),
                    theme.ok(),
                )),
                2,
            ));
        }
    }

    if !pen.staged_recovery_keys.is_empty() {
        lines.push((Line::from(""), 0));
        lines.push((
            Line::from(Span::styled("Staged Recovery Keys:", theme.warn())),
            0,
        ));
        for note in &pen.staged_recovery_keys {
            lines.push((
                Line::from(Span::styled(
                    format!("  {}", sanitize_single_line(note)),
                    theme.warn_text(),
                )),
                2,
            ));
        }
    }

    let active_xfrs = state.active_transfers_for_pen(&pen.pen_slug);
    if !active_xfrs.is_empty() {
        lines.push((Line::from(""), 0));
        lines.push((
            Line::from(Span::styled(
                format!("Active P2P Transfers ({}):", active_xfrs.len()),
                theme.ok(),
            )),
            0,
        ));
        for xfr in active_xfrs {
            let pct = xfr.percent();
            let bar = format_ascii_progress_bar(pct, 16);
            lines.push((
                Line::from(vec![
                    Span::styled("  [XFR] ", theme.ok()),
                    Span::styled(format!("{bar} {pct:>3}%  "), theme.bright()),
                    Span::styled(
                        format!(
                            "{} ({}/{})",
                            sanitize_single_line(&xfr.root_name),
                            format_transfer_bytes(xfr.bytes_done),
                            format_transfer_bytes(xfr.total_bytes),
                        ),
                        theme.base(),
                    ),
                ]),
                4,
            ));
        }
    }

    if !pen.pending_notices.is_empty() {
        lines.push((Line::from(""), 0));
        lines.push((
            Line::from(Span::styled(
                format!("Pending Notices ({}):", pen.pending_notices.len()),
                theme.warn(),
            )),
            0,
        ));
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
            lines.push((Line::from(Span::styled(desc, theme.base())), 2));
        }
    }

    lines.push((Line::from(""), 0));
    lines.push((
        Line::from(vec![
            Span::styled("[o]", theme.bright()),
            Span::styled(" open door  ", theme.dim()),
            Span::styled("[m]", theme.bright()),
            Span::styled(" DM  ", theme.dim()),
            Span::styled("[s]", theme.bright()),
            Span::styled(" shout  ", theme.dim()),
            Span::styled("[r]", theme.bright()),
            Span::styled(" sync  ", theme.dim()),
            Span::styled("[D]", theme.bright()),
            Span::styled(" doctor  ", theme.dim()),
            Span::styled("[y]", theme.bright()),
            Span::styled(" copy slug", theme.dim()),
        ]),
        0,
    ));
    osc8_candidates
}

fn append_member_inspector_lines(
    lines: &mut Vec<AnnotatedLine>,
    state: &TuiState,
    group: &MemberGroupView,
    theme: &Theme,
) {
    let handle = sanitize_single_line(&group.handle);
    let mut title = format!("Member · @{handle}");
    if group.is_owner_handle {
        title.push_str(" · OWNER");
    }
    if group.has_this_device {
        title.push_str(" · YOU");
    }
    lines.push((Line::from(Span::styled(title, theme.title())), 0));
    lines.push((Line::from(""), 0));

    let dev_summary = if group.host_count > 0 {
        format!(
            "{} active ({} hosting)",
            group.devices.len(),
            group.host_count
        )
    } else {
        format!("{} active", group.devices.len())
    };
    lines.push(kv_row("Devices:", dev_summary, theme.base(), theme));
    lines.push(kv_row(
        "Shares:",
        format!("{} active share(s)", group.total_share_count),
        theme.base(),
        theme,
    ));

    lines.push((Line::from(""), 0));
    lines.push((Line::from(Span::styled("Enrolled Devices", theme.dim())), 0));
    for dev in &group.devices {
        let dev_name = sanitize_single_line(&dev.device_name);
        let star = if dev.is_this_device { "*" } else { "" };
        let fp = sanitize_single_line(&dev.fingerprint);
        let mut spans = vec![
            Span::styled("  • ", theme.dim()),
            Span::styled(format!("{dev_name}{star}"), theme.bright()),
        ];
        if dev.is_host {
            spans.push(Span::styled("  [HOST]", theme.ok()));
        }
        spans.push(Span::styled(format!("  ({fp})"), theme.dim()));
        lines.push((Line::from(spans), 4));
    }

    lines.push((Line::from(""), 0));
    let toggle_label = if state.is_member_expanded(&group.handle) {
        " collapse devices  "
    } else {
        " expand devices  "
    };
    let mut footer_spans = vec![
        Span::styled("[Enter/Space]", theme.bright()),
        Span::styled(toggle_label, theme.dim()),
        Span::styled("[m]", theme.bright()),
        Span::styled(format!(" DM @{handle}  "), theme.dim()),
    ];
    if state
        .active_pen_view()
        .is_some_and(|p| p.local_is_owner)
        && !group.is_owner_handle
        && !group.has_this_device
    {
        footer_spans.push(Span::styled("[x]", theme.err_text()));
        footer_spans.push(Span::styled(" kick all  ", theme.dim()));
    }
    footer_spans.push(Span::styled("[y]", theme.bright()));
    footer_spans.push(Span::styled(" copy @handle", theme.dim()));
    lines.push((Line::from(footer_spans), 0));
}

fn append_device_inspector_lines(
    lines: &mut Vec<AnnotatedLine>,
    pen: &AdminPenView,
    dev: &AdminMemberView,
    theme: &Theme,
) {
    let handle = sanitize_single_line(&dev.handle);
    let dev_name = sanitize_single_line(&dev.device_name);
    let fp = sanitize_single_line(&dev.fingerprint);
    let pk_short = abbreviate_hex(&dev.device_pubkey_hex, 8, 8);

    lines.push((
        Line::from(Span::styled(
            format!("Device Inspector · @{handle} / {dev_name}"),
            theme.title(),
        )),
        0,
    ));
    lines.push((Line::from(""), 0));

    let mut role = if dev.is_host {
        "[HOST] hosting enabled".to_owned()
    } else {
        "device".to_owned()
    };
    if dev.is_this_device {
        role.push_str(" · THIS DEVICE");
    }
    if dev.is_owner_handle {
        role.push_str(" · OWNER HANDLE");
    }
    lines.push(kv_row(
        "Role:",
        role,
        if dev.is_host {
            theme.bright()
        } else {
            theme.base()
        },
        theme,
    ));
    lines.push(kv_row("Key ID:", fp, theme.bright(), theme));
    lines.push(kv_row("Ed25519 Pub:", pk_short, theme.dim(), theme));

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
    lines.push(kv_row(
        "Cert Grant:",
        grant_str,
        if dev.active_cert_grant_expires_at_unix.is_some() {
            theme.ok()
        } else {
            theme.dim()
        },
        theme,
    ));
    lines.push(kv_row(
        "Shares:",
        format!("{} active share(s)", dev.share_count),
        theme.base(),
        theme,
    ));

    lines.push((Line::from(""), 0));
    let mut actions = vec![
        Span::styled("[m]", theme.bright()),
        Span::styled(format!(" DM @{handle}  "), theme.dim()),
        Span::styled("[y]", theme.bright()),
        Span::styled(" copy Key ID  ", theme.dim()),
    ];
    if !pen.local_is_owner {
        actions.push(Span::styled("owner-only: kick", theme.dim()));
    } else if dev.is_this_device {
        actions.push(Span::styled(
            "kick blocked (use hogman recover)",
            theme.dim(),
        ));
    } else {
        actions.push(Span::styled("[x]", theme.bright()));
        actions.push(Span::styled(" kick/revoke", theme.dim()));
    }
    lines.push((Line::from(actions), 0));
}

fn append_share_inspector_lines(
    lines: &mut Vec<AnnotatedLine>,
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

    lines.push((
        Line::from(Span::styled(
            format!("Share Inspector · {slug} ({display_name})"),
            theme.title(),
        )),
        0,
    ));
    lines.push((Line::from(""), 0));

    let kind_label = match share.kind {
        HostShareKind::Web => format!("Web {badge}"),
        HostShareKind::Folder => format!("Folder {badge}"),
        HostShareKind::Game => {
            let proto = match share.game_proto {
                Some(GameProtocol::Tcp) => "TCP",
                Some(GameProtocol::Udp) => "UDP",
                Some(GameProtocol::TcpUdp) => "TCP+UDP",
                None => "UDP",
            };
            match share.default_port {
                Some(p) => format!("Listener ({proto} :{p}) {badge}"),
                None => format!("Listener ({proto}) {badge}"),
            }
        }
        HostShareKind::Stream => format!("Listener (TCP) {badge}"),
    };
    lines.push(kv_row("Kind:", kind_label, theme.bright(), theme));

    let multi_host_listener = matches!(share.kind, HostShareKind::Stream | HostShareKind::Game)
        && pen
            .shares
            .iter()
            .filter(|s| {
                matches!(s.kind, HostShareKind::Stream | HostShareKind::Game)
                    && s.share_slug == share.share_slug
            })
            .count()
            > 1;

    let mut osc8_candidate = None;
    match share.kind {
        HostShareKind::Game => {
            // NEVER emit an https:// URL or OSC 8 link for listeners.
            let connect_cmd = if multi_host_listener && !share.host_pubkey_hex.is_empty() {
                format!(
                    "hogman connect --pen {pen_slug} {slug} --peer {}",
                    sanitize_single_line(&share.host_pubkey_hex)
                )
            } else {
                format!("hogman connect --pen {pen_slug} {slug}")
            };
            lines.push(kv_row("Connect CLI:", connect_cmd, theme.bright(), theme));
        }
        HostShareKind::Stream => {
            // NEVER emit an https:// URL or OSC 8 link for listeners (`RT-4`, `RT-9`).
            let connect_cmd = if multi_host_listener && !share.host_pubkey_hex.is_empty() {
                format!(
                    "hogman connect --pen {pen_slug} {slug} --peer {}",
                    sanitize_single_line(&share.host_pubkey_hex)
                )
            } else {
                format!("hogman connect --pen {pen_slug} {slug}")
            };
            lines.push(kv_row("Connect CLI:", connect_cmd, theme.bright(), theme));
            let mode_str = match (share.stream_http_identity, share.stream_allow_relay) {
                (true, true) => "http_identity, direct_only=false",
                (true, false) => "http_identity, direct_only=true",
                (false, true) => "raw, direct_only=false",
                (false, false) => "raw, direct_only=true",
            };
            lines.push(kv_row("Listener Mode:", mode_str.to_owned(), theme.base(), theme));
        }
        HostShareKind::Web | HostShareKind::Folder => {
            if let Some(url) = build_validated_share_https_url(&share.fqdn) {
                let link_style = theme.ok().add_modifier(Modifier::UNDERLINED);
                lines.push((Line::from(""), 0));
                lines.push((
                    Line::from(Span::styled("HTTPS URL (OSC 8 clickable):", theme.dim())),
                    0,
                ));
                let url_line_idx = lines.len();
                lines.push((Line::from(Span::styled(url.clone(), link_style)), 0));
                lines.push((Line::from(""), 0));
                if url.len() <= usize::from(inner_width) {
                    osc8_candidate = Some(PendingOsc8Candidate {
                        line_index: url_line_idx,
                        x_offset: 0,
                        url,
                        style: link_style,
                    });
                }
            } else {
                lines.push(kv_row(
                    "FQDN:",
                    sanitize_single_line(&share.fqdn),
                    theme.base(),
                    theme,
                ));
            }
        }
    }

    let tls_str = match share.kind {
        HostShareKind::Game => "n/a (Direct-Only ALPN_GAME QUIC)".to_owned(),
        HostShareKind::Stream => "n/a (ALPN_STREAM mutual Ed25519 QUIC)".to_owned(),
        HostShareKind::Web | HostShareKind::Folder => share
            .cert_status
            .as_deref()
            .map(sanitize_single_line)
            .unwrap_or_else(|| "unknown".to_owned()),
    };
    lines.push(kv_row("TLS Status:", tls_str, theme.base(), theme));

    let host_suffix = if share.hosted_by_this_device {
        "(this machine)"
    } else {
        "(remote host)"
    };
    lines.push(kv_row(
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
        let fallback = if matches!(share.kind, HostShareKind::Stream | HostShareKind::Game) {
            "(configured in local streams.json)"
        } else {
            "(configured in local shares.json)"
        };
        share
            .upstream_target
            .as_deref()
            .map(sanitize_single_line)
            .unwrap_or_else(|| fallback.to_owned())
    } else {
        "(local to remote hostd)".to_owned()
    };
    lines.push(kv_row("Upstream:", upstream_str, theme.dim(), theme));

    let proxy_str = match pen.proxy_port {
        Some(port) => format!("127.0.0.1:{port}"),
        None => "offline".to_owned(),
    };
    lines.push(kv_row("Local Proxy:", proxy_str, theme.base(), theme));

    lines.push((Line::from(""), 0));
    let copy_what = match share.kind {
        HostShareKind::Game | HostShareKind::Stream => "connect cmd",
        HostShareKind::Web | HostShareKind::Folder => "URL",
    };
    let mut actions = Vec::new();
    if share.kind.has_https_url() {
        actions.push(Span::styled("[O]", theme.bright()));
        actions.push(Span::styled(" open in browser  ", theme.dim()));
    }
    actions.push(Span::styled("[y]", theme.bright()));
    actions.push(Span::styled(format!(" copy {copy_what}  "), theme.dim()));
    actions.push(Span::styled("[n]", theme.bright()));
    actions.push(Span::styled(" new share  ", theme.dim()));
    if matches!(share.kind, HostShareKind::Stream | HostShareKind::Game) {
        actions.push(Span::styled("manage via hogman listen", theme.dim()));
    } else if share.hosted_by_this_device {
        actions.push(Span::styled("[x]", theme.bright()));
        actions.push(Span::styled(" remove share", theme.dim()));
    } else {
        actions.push(Span::styled("remove on host only", theme.dim()));
    }
    lines.push((Line::from(actions), 0));

    osc8_candidate
}

fn append_door_inspector_lines(
    lines: &mut Vec<AnnotatedLine>,
    pen: &AdminPenView,
    row: &DoorPanelRow,
    theme: &Theme,
) {
    let pen_slug = sanitize_single_line(&pen.pen_slug);
    match row {
        DoorPanelRow::NoDoor => {
            let kind_str = if pen.local_is_owner {
                "JoinPen (owner, streams knocks until closed)"
            } else {
                "AddOwnDevice (member, single-use)"
            };
            lines.push((
                Line::from(Span::styled(
                    format!("PO Box Door · {pen_slug}"),
                    theme.title(),
                )),
                0,
            ));
            lines.push((Line::from(""), 0));
            lines.push((
                Line::from(Span::styled(
                    format!("No door is currently open on '{pen_slug}'."),
                    theme.dim(),
                )),
                0,
            ));
            lines.push((
                Line::from(vec![
                    Span::styled("[o]", theme.bright()),
                    Span::styled(
                        format!(" open a {kind_str} door (default 1h, max 7d)"),
                        theme.base(),
                    ),
                ]),
                0,
            ));
            lines.push((Line::from(""), 0));
            lines.push((
                Line::from(Span::styled(
                    "Single-door policy: at most one open door per pen per device.",
                    theme.dim(),
                )),
                0,
            ));
        }
        DoorPanelRow::LiveDoor(d) => {
            let role = sanitize_single_line(&d.role_label);
            let rem = sanitize_single_line(&d.expires_label);
            lines.push((
                Line::from(Span::styled(
                    format!("● DOOR OPEN · {role} · {rem}"),
                    theme.banner(),
                )),
                0,
            ));
            lines.push((Line::from(""), 0));
            lines.push(kv_row(
                "Door ID:",
                abbreviate_hex(&d.window_id_hex, 8, 4),
                theme.base(),
                theme,
            ));
            let buf_val = if d.max_knocks == 1 {
                format!("{} / 1 (single-use)", d.knocks_count)
            } else {
                format!("{} / {} pending", d.knocks_count, d.max_knocks)
            };
            lines.push(kv_row("Buffer:", buf_val, theme.base(), theme));
            lines.push(kv_row(
                "Origin:",
                "Live session poller active (2s)",
                theme.ok(),
                theme,
            ));
            lines.push((Line::from(""), 0));
            lines.push((
                Line::from(vec![
                    Span::styled("[o]", theme.bright()),
                    Span::styled(" / ", theme.dim()),
                    Span::styled("[Enter]", theme.bright()),
                    Span::styled(" show full-width borderless hgd1. key band", theme.base()),
                ]),
                0,
            ));
            lines.push((
                Line::from(vec![
                    Span::styled("[y]", theme.bright()),
                    Span::styled(" copy 94-char hgd1. key  ", theme.dim()),
                    Span::styled("[c]", theme.bright()),
                    Span::styled(" close door & wipe pending", theme.dim()),
                ]),
                0,
            ));
        }
        DoorPanelRow::PersistedDoor(d) => {
            let rem = format_remaining_ttl(d.expires_at_unix, crate::ops::unix_now_secs());
            lines.push((
                Line::from(Span::styled(
                    format!("◐ DOOR OPEN (shell) · {rem}"),
                    theme.banner(),
                )),
                0,
            ));
            lines.push((Line::from(""), 0));
            lines.push(kv_row(
                "Door ID:",
                abbreviate_hex(&d.door_id_hex, 8, 4),
                theme.base(),
                theme,
            ));
            lines.push(kv_row(
                "Origin:",
                "Opened from shell CLI (pobox_doors.json)",
                theme.warn_text(),
                theme,
            ));
            lines.push((Line::from(""), 0));
            lines.push((
                Line::from(vec![
                    Span::styled("[o]", theme.bright()),
                    Span::styled(" / ", theme.dim()),
                    Span::styled("[Enter]", theme.bright()),
                    Span::styled(" attach live polling & view hgd1. key  ", theme.dim()),
                    Span::styled("[c]", theme.bright()),
                    Span::styled(" close door", theme.dim()),
                ]),
                0,
            ));
        }
        DoorPanelRow::Request(req) => {
            // STRICTLY NEVER display the 6-digit SAS code in passive Details view!
            match req {
                PendingRequestItem::JoinDrop {
                    door_id_hex,
                    handle,
                    device_name,
                    fingerprint,
                    wants_host,
                    is_owner_handle_collision,
                    pending_restore_member_id,
                    ..
                } => {
                    lines.push((
                        Line::from(Span::styled("Pending JoinPen Request", theme.warn())),
                        0,
                    ));
                    if let Some(mid_hex) = pending_restore_member_id.as_deref() {
                        let h = sanitize_single_line(handle);
                        lines.push((Line::from(""), 0));
                        lines.push((
                            Line::from(vec![
                                Span::styled("WARNING: ", theme.err()),
                                Span::styled(
                                    format!(
                                        "RESTORES @{h}'s original identity (member_id {}) — they will inherit all app accounts keyed to @{h}.",
                                        sanitize_single_line(mid_hex),
                                    ),
                                    theme.err_text(),
                                ),
                            ]),
                            0,
                        ));
                    }
                    lines.push((Line::from(""), 0));
                    lines.push(kv_row(
                        "Handle:",
                        format!("@{}", sanitize_single_line(handle)),
                        theme.bright(),
                        theme,
                    ));
                    lines.push(kv_row(
                        "New Device:",
                        sanitize_single_line(device_name),
                        theme.base(),
                        theme,
                    ));
                    let (role_str, role_style) = if *is_owner_handle_collision {
                        (
                            "[!OWN] OWNER-HANDLE collision (host forced OFF; Step 2 OWNER-HANDLE)",
                            theme.err_text(),
                        )
                    } else if *wants_host {
                        (
                            "[HOST] hosting requested (requires Step 2 exact SERVER token)",
                            theme.err_text(),
                        )
                    } else {
                        ("device", theme.base())
                    };
                    lines.push(kv_row("Role:", role_str, role_style, theme));
                    lines.push(kv_row(
                        "Key ID:",
                        sanitize_single_line(fingerprint),
                        theme.bright(),
                        theme,
                    ));
                    lines.push(kv_row(
                        "Door ID:",
                        abbreviate_hex(door_id_hex, 8, 4),
                        theme.dim(),
                        theme,
                    ));
                    lines.push((Line::from(""), 0));
                    lines.push((
                        Line::from(Span::styled(
                            "6-digit SAS verification code is hidden in passive view.",
                            theme.warn_text(),
                        )),
                        0,
                    ));
                    lines.push((
                        Line::from(vec![
                            Span::styled("[a]", theme.bright()),
                            Span::styled(" / ", theme.dim()),
                            Span::styled("[Enter]", theme.bright()),
                            Span::styled(" verify 6-digit code & approve", theme.base()),
                        ]),
                        0,
                    ));
                }
                PendingRequestItem::JoinBackfill {
                    door_id_hex,
                    handle,
                    device_name,
                    fingerprint,
                    is_owner_handle_collision,
                    pending_restore_member_id,
                    ..
                } => {
                    lines.push((
                        Line::from(Span::styled(
                            "Pending Directory Backfill (already active in Layer-0)",
                            theme.warn(),
                        )),
                        0,
                    ));
                    if let Some(mid_hex) = pending_restore_member_id.as_deref() {
                        let h = sanitize_single_line(handle);
                        lines.push((Line::from(""), 0));
                        lines.push((
                            Line::from(vec![
                                Span::styled("WARNING: ", theme.err()),
                                Span::styled(
                                    format!(
                                        "RESTORES @{h}'s original identity (member_id {}) — they will inherit all app accounts keyed to @{h}.",
                                        sanitize_single_line(mid_hex),
                                    ),
                                    theme.err_text(),
                                ),
                            ]),
                            0,
                        ));
                    }
                    lines.push((Line::from(""), 0));
                    lines.push(kv_row(
                        "Handle:",
                        format!("@{}", sanitize_single_line(handle)),
                        theme.bright(),
                        theme,
                    ));
                    lines.push(kv_row(
                        "Device:",
                        sanitize_single_line(device_name),
                        theme.base(),
                        theme,
                    ));
                    lines.push(kv_row(
                        "Key ID:",
                        sanitize_single_line(fingerprint),
                        theme.bright(),
                        theme,
                    ));
                    lines.push(kv_row(
                        "Door ID:",
                        abbreviate_hex(door_id_hex, 8, 4),
                        theme.dim(),
                        theme,
                    ));
                    if *is_owner_handle_collision {
                        lines.push((Line::from(""), 0));
                        lines.push((
                            Line::from(vec![
                                Span::styled("Owner-handle collision: ", theme.err()),
                                Span::styled(
                                    "requires exact OWNER-HANDLE confirmation.",
                                    theme.err_text(),
                                ),
                            ]),
                            2,
                        ));
                    }
                    lines.push((Line::from(""), 0));
                    lines.push((
                        Line::from(vec![
                            Span::styled("[a]", theme.bright()),
                            Span::styled(" / ", theme.dim()),
                            Span::styled("[Enter]", theme.bright()),
                            Span::styled(" backfill encrypted directory entry", theme.base()),
                        ]),
                        0,
                    ));
                }
                PendingRequestItem::AddOwnDrop {
                    door_id_hex,
                    handle,
                    device_name,
                    fingerprint,
                    ..
                } => {
                    let (title_text, action_text) = if pen.local_is_owner {
                        (
                            "Pending Own-Device Request",
                            " verify 6-digit code & approve",
                        )
                    } else {
                        (
                            "Pending AddOwnDevice Request (forward to pen owner)",
                            " verify 6-digit code & forward to owner",
                        )
                    };
                    lines.push((Line::from(Span::styled(title_text, theme.warn())), 0));
                    lines.push((Line::from(""), 0));
                    lines.push(kv_row(
                        "Handle:",
                        format!("@{}", sanitize_single_line(handle)),
                        theme.bright(),
                        theme,
                    ));
                    lines.push(kv_row(
                        "New Device:",
                        sanitize_single_line(device_name),
                        theme.base(),
                        theme,
                    ));
                    lines.push(kv_row("Role:", "device (non-host)", theme.base(), theme));
                    lines.push(kv_row(
                        "Key ID:",
                        sanitize_single_line(fingerprint),
                        theme.bright(),
                        theme,
                    ));
                    lines.push(kv_row(
                        "Door ID:",
                        abbreviate_hex(door_id_hex, 8, 4),
                        theme.dim(),
                        theme,
                    ));
                    lines.push((Line::from(""), 0));
                    lines.push((
                        Line::from(Span::styled(
                            "6-digit SAS verification code is hidden in passive view.",
                            theme.warn_text(),
                        )),
                        0,
                    ));
                    lines.push((
                        Line::from(vec![
                            Span::styled("[a]", theme.bright()),
                            Span::styled(" / ", theme.dim()),
                            Span::styled("[Enter]", theme.bright()),
                            Span::styled(action_text, theme.base()),
                        ]),
                        0,
                    ));
                }
                PendingRequestItem::AddOwnBackfill {
                    door_id_hex,
                    handle,
                    device_name,
                    fingerprint,
                    ..
                } => {
                    lines.push((
                        Line::from(Span::styled(
                            "Pending Own-Device Directory Backfill (already active in Layer-0)",
                            theme.warn(),
                        )),
                        0,
                    ));
                    lines.push((Line::from(""), 0));
                    lines.push(kv_row(
                        "Handle:",
                        format!("@{}", sanitize_single_line(handle)),
                        theme.bright(),
                        theme,
                    ));
                    lines.push(kv_row(
                        "Device:",
                        sanitize_single_line(device_name),
                        theme.base(),
                        theme,
                    ));
                    lines.push(kv_row("Role:", "device (non-host)", theme.base(), theme));
                    lines.push(kv_row(
                        "Key ID:",
                        sanitize_single_line(fingerprint),
                        theme.bright(),
                        theme,
                    ));
                    lines.push(kv_row(
                        "Door ID:",
                        abbreviate_hex(door_id_hex, 8, 4),
                        theme.dim(),
                        theme,
                    ));
                    lines.push((Line::from(""), 0));
                    lines.push((
                        Line::from(Span::styled(
                            "6-digit SAS verification code is hidden in passive view.",
                            theme.warn_text(),
                        )),
                        0,
                    ));
                    lines.push((
                        Line::from(vec![
                            Span::styled("[a]", theme.bright()),
                            Span::styled(" / ", theme.dim()),
                            Span::styled("[Enter]", theme.bright()),
                            Span::styled(
                                " verify 6-digit code & backfill encrypted directory",
                                theme.base(),
                            ),
                        ]),
                        0,
                    ));
                }
                PendingRequestItem::OwnerDeviceAdd {
                    msg_id_hex,
                    authoritative_handle,
                    requester_device_name,
                    new_device_name,
                    fingerprint,
                } => {
                    lines.push((
                        Line::from(Span::styled(
                            "Pending Owner Device-Add Request (pobox/owner)",
                            theme.warn(),
                        )),
                        0,
                    ));
                    lines.push((Line::from(""), 0));
                    lines.push(kv_row(
                        "Handle:",
                        format!(
                            "@{} (authoritative directory handle)",
                            sanitize_single_line(authoritative_handle)
                        ),
                        theme.bright(),
                        theme,
                    ));
                    lines.push(kv_row(
                        "Via Device:",
                        format!(
                            "{} (already verified 6-digit SAS)",
                            sanitize_single_line(requester_device_name)
                        ),
                        theme.base(),
                        theme,
                    ));
                    lines.push(kv_row(
                        "New Device:",
                        sanitize_single_line(new_device_name),
                        theme.base(),
                        theme,
                    ));
                    lines.push(kv_row("Role:", "device (non-host)", theme.base(), theme));
                    lines.push(kv_row(
                        "Key ID:",
                        sanitize_single_line(fingerprint),
                        theme.bright(),
                        theme,
                    ));
                    lines.push(kv_row(
                        "Message ID:",
                        abbreviate_hex(msg_id_hex, 8, 4),
                        theme.dim(),
                        theme,
                    ));
                    lines.push((Line::from(""), 0));
                    lines.push((
                        Line::from(vec![
                            Span::styled("[a]", theme.bright()),
                            Span::styled(" / ", theme.dim()),
                            Span::styled("[Enter]", theme.bright()),
                            Span::styled(" approve or skip device-add request", theme.base()),
                        ]),
                        0,
                    ));
                }
                PendingRequestItem::IncomingSend {
                    short_id,
                    sender_handle,
                    sender_device,
                    sender_fingerprint,
                    root_name,
                    kind,
                    file_count,
                    total_bytes,
                    dest_preview,
                    expires_at_unix,
                    ..
                } => {
                    let rem = format_remaining_ttl(*expires_at_unix, crate::ops::unix_now_secs());
                    let sender_label = format!(
                        "{} [{}]",
                        format_send_peer_label(sender_handle, sender_device),
                        sanitize_single_line(sender_fingerprint),
                    );
                    let kind_desc = if kind == "folder" {
                        format!("Folder ({file_count} file(s))")
                    } else {
                        "File".to_owned()
                    };
                    lines.push((
                        Line::from(Span::styled(
                            "Pending Incoming Direct P2P Send [SND]",
                            theme.warn(),
                        )),
                        0,
                    ));
                    lines.push((Line::from(""), 0));
                    lines.push(kv_row(
                        "Transfer ID:",
                        sanitize_single_line(short_id),
                        theme.bright(),
                        theme,
                    ));
                    lines.push(kv_row("From:", sender_label, theme.bright(), theme));
                    lines.push(kv_row(
                        "Item:",
                        sanitize_single_line(root_name),
                        theme.bright(),
                        theme,
                    ));
                    lines.push(kv_row("Kind:", kind_desc, theme.base(), theme));
                    lines.push(kv_row(
                        "Size:",
                        format_transfer_bytes(*total_bytes),
                        theme.base(),
                        theme,
                    ));
                    lines.push(kv_row(
                        "Save to:",
                        sanitize_single_line(dest_preview),
                        theme.ok(),
                        theme,
                    ));
                    lines.push(kv_row("Expires:", rem, theme.warn_text(), theme));
                    lines.push(kv_row(
                        "Transport:",
                        "Direct P2P UDP (reveals public IP/UDP port; zero bytes relayed)",
                        theme.dim(),
                        theme,
                    ));
                    lines.push((Line::from(""), 0));
                    lines.push((
                        Line::from(vec![
                            Span::styled("[a]", theme.bright()),
                            Span::styled(" / ", theme.dim()),
                            Span::styled("[Enter]", theme.bright()),
                            Span::styled(" review & accept / decline  ", theme.base()),
                            Span::styled("[y]", theme.bright()),
                            Span::styled(" copy sender Key ID", theme.dim()),
                        ]),
                        0,
                    ));
                    lines.push((
                        Line::from(Span::styled(
                            format!(
                                "Different folder? hogman receive {} --dir <path>",
                                sanitize_single_line(short_id),
                            ),
                            theme.dim(),
                        )),
                        0,
                    ));
                }
            }
        }
        DoorPanelRow::ActiveTransfer(xfr) => {
            let pct = xfr.percent();
            let bar = format_ascii_progress_bar(pct, 24);
            let dir_label = if xfr.direction == "outbound" {
                "Outbound (sending)"
            } else {
                "Inbound (receiving)"
            };
            lines.push((
                Line::from(Span::styled(
                    "Active Direct P2P Transfer [XFR]",
                    theme.ok(),
                )),
                0,
            ));
            lines.push((Line::from(""), 0));
            lines.push(kv_row(
                "Transfer ID:",
                sanitize_single_line(&xfr.short_id),
                theme.bright(),
                theme,
            ));
            lines.push(kv_row("Direction:", dir_label, theme.base(), theme));
            lines.push(kv_row(
                "Peer:",
                sanitize_single_line(&xfr.peer_label),
                theme.bright(),
                theme,
            ));
            lines.push(kv_row(
                "Item:",
                sanitize_single_line(&xfr.root_name),
                theme.bright(),
                theme,
            ));
            lines.push(kv_row(
                "Progress:",
                format!("{bar} {pct}%"),
                theme.ok(),
                theme,
            ));
            lines.push(kv_row(
                "Transferred:",
                format!(
                    "{} / {} ({}/{} file(s))",
                    format_transfer_bytes(xfr.bytes_done),
                    format_transfer_bytes(xfr.total_bytes),
                    xfr.files_done,
                    xfr.file_count,
                ),
                theme.base(),
                theme,
            ));
            if let Some(ref note) = xfr.status_note {
                lines.push(kv_row(
                    "Status:",
                    sanitize_single_line(note),
                    theme.warn_text(),
                    theme,
                ));
            }
            if xfr.direction == "inbound" {
                lines.push((Line::from(""), 0));
                lines.push((
                    Line::from(vec![
                        Span::styled("[c]", theme.bright()),
                        Span::styled(" cancel transfer  ", theme.base()),
                        Span::styled("[y]", theme.bright()),
                        Span::styled(" copy transfer ID", theme.dim()),
                    ]),
                    0,
                ));
            }
        }
    }
}

fn format_ascii_progress_bar(percent: u8, width: usize) -> String {
    let filled = ((usize::from(percent.min(100)) * width) + 50) / 100;
    let filled = filled.min(width);
    let empty = width.saturating_sub(filled);
    format!("[{}{}]", "█".repeat(filled), "░".repeat(empty))
}

enum StreamItem<'a> {
    Received(&'a AdminInboxMessageView),
    SentDm(&'a SentDmEntry),
    Secret(&'a AdminSealedSecretView),
    Agent(&'a AdminAgentResultView),
}

fn build_messages_lines(
    state: &TuiState,
    theme: &Theme,
    inner_width: u16,
) -> (Vec<AnnotatedLine>, Vec<AnnotatedLine>) {
    let mut pinned_header: Vec<AnnotatedLine> = Vec::new();
    let mut lines: Vec<AnnotatedLine> = Vec::new();
    let Some(pen) = state.active_pen_view() else {
        lines.push((
            Line::from(Span::styled(
                if state.snapshot.state_error.is_some() {
                    "Messages unavailable while local state is unreadable."
                } else {
                    "No pen selected."
                },
                theme.dim(),
            )),
            0,
        ));
        return (pinned_header, lines);
    };

    // 1. Anchored pinned owner shout banner above a clean dim horizontal rule.
    if let Some(pinned) = pen.inbox_messages.iter().rev().find(|m| m.pinned) {
        let seq_tag = pinned
            .shout_seq
            .map_or_else(|| "PIN".to_owned(), |s| format!("PIN #{s}"));
        let sender = sanitize_single_line(&pinned.sender_handle);
        let body = sanitize_single_line(&pinned.body_text);
        let prefix = format!("[{seq_tag}] @{sender}: ");
        let pin_indent = display_width(&prefix).min(18);
        pinned_header.push((
            Line::from(vec![
                Span::styled(format!("[{seq_tag}] "), theme.banner()),
                Span::styled(format!("@{sender}: "), theme.banner()),
                Span::styled(body, theme.banner()),
            ])
            .style(theme.banner()),
            pin_indent,
        ));
        let rule_w = usize::from(inner_width).max(1);
        pinned_header.push((Line::from(Span::styled("─".repeat(rule_w), theme.dim())), 0));
    }

    // 2. Unified chronological newest-at-bottom stream for the SELECTED pen only.
    let now_unix = crate::ops::unix_now_secs();
    let tz = state.config.timezone;
    let tf = state.config.time_format;
    let msg_gutter = message_gutter_width(tf);
    let notice_gutter = notice_gutter_width(tf);
    let notice_pad = " ".repeat(notice_gutter);

    let mut items: Vec<(i64, u8, usize, StreamItem<'_>)> = Vec::new();
    for (idx, msg) in pen.inbox_messages.iter().enumerate() {
        items.push((msg.sent_at_unix, 0, idx, StreamItem::Received(msg)));
    }
    if let Some(sent_dms) = state.snapshot.sent_dms_by_pen.get(&pen.pen_slug) {
        for (idx, dm) in sent_dms.iter().enumerate() {
            items.push((dm.sent_at_unix, 1, idx, StreamItem::SentDm(dm)));
        }
    }
    for (idx, sec) in pen.sealed_secrets.iter().enumerate() {
        let sort_ts = sec
            .sent_at_unix
            .unwrap_or_else(|| sec.expires_at_unix.saturating_sub(7 * 86_400));
        items.push((sort_ts, 2, idx, StreamItem::Secret(sec)));
    }
    if state.config.show_agent_results {
        for (idx, ar) in pen.agent_results.iter().enumerate() {
            items.push((ar.sent_at_unix, 3, idx, StreamItem::Agent(ar)));
        }
    }
    items.sort_by_key(|(ts, kind_order, idx, _)| (*ts, *kind_order, *idx));

    for (pos, (_, _, _, item)) in items.into_iter().enumerate() {
        if pos > 0 {
            lines.push((Line::from(""), 0));
        }
        match item {
            StreamItem::Received(msg) => {
                let ts = format_unix_hhmm(msg.sent_at_unix, tz, tf);
                let sender = sanitize_single_line(&msg.sender_handle);
                let body = sanitize_single_line(&msg.body_text);
                let is_shout =
                    msg.pinned || matches!(msg.kind_label.as_str(), "shout" | "pinned_shout");
                if is_shout {
                    lines.push((
                        Line::from(vec![
                            Span::styled(format!("{ts}  "), theme.dim()),
                            Span::styled("SHOUT   ", theme.warn()),
                            Span::styled(format!("@{sender}: "), theme.bright()),
                            Span::styled(body, theme.warn_text()),
                        ]),
                        msg_gutter,
                    ));
                } else {
                    lines.push((
                        Line::from(vec![
                            Span::styled(format!("{ts}  "), theme.dim()),
                            Span::styled("DM <-   ", theme.ok()),
                            Span::styled(format!("@{sender}: "), theme.bright()),
                            Span::styled(body, theme.base()),
                        ]),
                        msg_gutter,
                    ));
                }
            }
            StreamItem::SentDm(dm) => {
                let ts = format_unix_hhmm(dm.sent_at_unix, tz, tf);
                let recipient = sanitize_single_line(&dm.recipient);
                let body = sanitize_single_line(&dm.body_text);
                lines.push((
                    Line::from(vec![
                        Span::styled(format!("{ts}  "), theme.dim()),
                        Span::styled("DM ->   ", theme.dim()),
                        Span::styled(format!("You to @{recipient}: "), theme.dim()),
                        Span::styled(body, theme.base()),
                    ]),
                    msg_gutter,
                ));
            }
            StreamItem::Secret(sec) => {
                // Strictly metadata-only `SecretDrop` (NEVER plaintext or ciphertext!).
                let ts_str = sec
                    .sent_at_unix
                    .map(|t| format_unix_hhmm(t, tz, tf))
                    .unwrap_or_else(|| missing_time_placeholder(tf).to_owned());
                let sender = sanitize_single_line(&sec.sender_handle);
                let msg_id = sanitize_single_line(&sec.msg_id_hex);
                let short_id: String = msg_id.chars().take(8).collect();
                let size_str = sec
                    .size_bytes
                    .map_or_else(|| "sealed".to_owned(), format_bytes_brief);
                let rem = format_remaining_ttl(sec.expires_at_unix, now_unix);
                lines.push((
                    Line::from(vec![
                        Span::styled(format!("{ts_str}  "), theme.dim()),
                        Span::styled(format!("[SECRET {short_id}] "), theme.warn()),
                        Span::styled(
                            format!("from @{sender} ({size_str}, {rem}) — sealed at rest"),
                            theme.base(),
                        ),
                    ]),
                    notice_gutter,
                ));
                lines.push((
                    Line::from(Span::styled(
                        format!(
                            "{notice_pad}decrypt: hogman inbox read-secret {msg_id} --out <file>"
                        ),
                        theme.dim(),
                    )),
                    notice_gutter,
                ));
            }
            StreamItem::Agent(ar) => {
                // Strictly metadata-only `AgentResult` (NEVER raw `.bin` bytes!).
                let ts = format_unix_hhmm(ar.sent_at_unix, tz, tf);
                let sender = sanitize_single_line(&ar.sender_handle);
                let msg_id = sanitize_single_line(&ar.msg_id_hex);
                let short_id: String = msg_id.chars().take(8).collect();
                let size_str = format_bytes_brief(ar.size_bytes);
                lines.push((
                    Line::from(vec![
                        Span::styled(format!("{ts}  "), theme.dim()),
                        Span::styled(format!("[AGENT {short_id}] "), theme.warn()),
                        Span::styled(format!("from @{sender} ({size_str})"), theme.base()),
                    ]),
                    notice_gutter,
                ));
                lines.push((
                    Line::from(Span::styled(
                        format!("{notice_pad}isolated binary artifact (never rendered raw)"),
                        theme.dim(),
                    )),
                    notice_gutter,
                ));
            }
        }
    }

    if lines.is_empty() {
        lines.push((
            Line::from(Span::styled("No messages in this pen yet.", theme.dim())),
            0,
        ));
    }

    lines.push((Line::from(""), 0));
    lines.push((
        Line::from(vec![
            Span::styled("Synced via hogman-daemon", theme.dim()),
            Span::styled(" · ", theme.dim()),
            Span::styled("[m]", theme.bright()),
            Span::styled(" DM  ", theme.dim()),
            Span::styled("[s]", theme.bright()),
            Span::styled(" shout  ", theme.dim()),
            Span::styled("[r]", theme.bright()),
            Span::styled(" resync", theme.dim()),
        ]),
        0,
    ));
    (pinned_header, lines)
}

fn build_activity_lines(state: &TuiState, theme: &Theme) -> Vec<AnnotatedLine> {
    if state.log_lines.is_empty() {
        return vec![(
            Line::from(Span::styled(
                "No activity yet. Press [r] to sync, [D] for doctor, or [?] for keybindings.",
                theme.dim(),
            )),
            0,
        )];
    }

    let tz = state.config.timezone;
    let tf = state.config.time_format;
    let activity_gutter = activity_gutter_width(tf);
    let mut out: Vec<AnnotatedLine> = Vec::with_capacity(state.log_lines.len() * 2);
    for entry in &state.log_lines {
        let is_indented_subline = !out.is_empty() && entry.text.starts_with("  ");
        if is_indented_subline {
            let sub_body = sanitize_single_line(entry.text.trim_start());
            let sub_style = match entry.level {
                LogLevel::Error => theme.err_text(),
                LogLevel::Warn => theme.warn_text(),
                LogLevel::Ok => theme.base(),
                LogLevel::Info => theme.dim(),
            };
            let mut spans = vec![
                Span::styled(" ".repeat(activity_gutter), theme.dim()),
                Span::styled(sub_body, sub_style),
            ];
            if entry.repeat_count > 1 {
                spans.push(Span::styled(
                    format!(" (×{})", entry.repeat_count),
                    theme.dim(),
                ));
            }
            out.push((Line::from(spans), activity_gutter));
            continue;
        }

        if !out.is_empty() {
            out.push((Line::from(""), 0));
        }

        let ts = format_unix_hhmm(entry.timestamp_unix, tz, tf);
        let (badge, badge_style, body_style) = match entry.level {
            LogLevel::Ok => ("OK  ", theme.badge_ok(), theme.base()),
            LogLevel::Warn => ("WARN", theme.warn(), theme.base()),
            LogLevel::Error => ("ERR ", theme.err(), theme.err_text()),
            LogLevel::Info => ("INFO", theme.dim(), theme.base()),
        };
        let mut spans = vec![
            Span::styled(format!("{ts} "), theme.dim()),
            Span::styled(badge, badge_style),
            Span::styled("  ", theme.base()),
            Span::styled(sanitize_single_line(&entry.text), body_style),
        ];
        if entry.repeat_count > 1 {
            spans.push(Span::styled(
                format!(" (×{})", entry.repeat_count),
                theme.dim(),
            ));
        }
        out.push((Line::from(spans), activity_gutter));
    }
    out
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
