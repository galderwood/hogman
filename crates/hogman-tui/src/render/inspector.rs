//! Right main pane renderer (`Details`, `Messages`, `Activity`) with hanging-indent
//! pre-wrapping, scroll indicators, MUD-style newest-at-bottom `Messages`, and exact post-draw
//! OSC 8 hyperlink placement.

use hogman_dag::pobox::{POBOX_APP_DM, POBOX_APP_SHOUT};
use hogman_dag::{HostShareKind, StreamProto};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Padding, Paragraph};

use crate::client_state::{EnvelopeLane, SentEnvelopeMeta};
use crate::daemon::{AdminEnvelopeView, AdminMemberView, AdminPenView, AdminShareView};

use super::super::config::Vt100TimeFormat;
use super::super::osc8::{Osc8Link, build_validated_share_https_url};
use super::super::pobox_door::format_remaining_ttl;
use super::super::sanitize::sanitize_single_line;
use super::super::state::{
    DoorPanelRow, FocusPanel, LogLevel, MemberGroupView, MemberPanelRow, PendingRequestItem,
    RightTab, TuiState,
};
use super::super::theme::Theme;
use super::panels::share_status_badge;
use super::{
    RenderOutput, abbreviate_hex, display_width, format_stream_connect_cmd, format_unix_hhmm,
    kv_hanging_indent, kv_line, status_style, time_display_width,
    wrap_annotated_lines_with_offsets,
};

struct PendingOsc8Candidate {
    line_index: usize,
    x_offset: u16,
    url: String,
    style: Style,
}

type AnnotatedLine = (Line<'static>, usize);

const fn activity_gutter_width(tf: Vt100TimeFormat) -> usize {
    time_display_width(tf) + 7
}
const fn message_gutter_width(tf: Vt100TimeFormat) -> usize {
    time_display_width(tf) + 10
}
const fn notice_gutter_width(tf: Vt100TimeFormat) -> usize {
    time_display_width(tf) + 2
}

struct InspectorBuilder<'a> {
    lines: Vec<AnnotatedLine>,
    theme: &'a Theme,
}

impl<'a> InspectorBuilder<'a> {
    fn new(theme: &'a Theme) -> Self {
        Self {
            lines: Vec::new(),
            theme,
        }
    }

    fn blank(&mut self) {
        self.lines.push((Line::from(""), 0));
    }

    fn styled(&mut self, text: impl Into<String>, style: Style, indent: usize) {
        self.lines.push((Line::from(Span::styled(text.into(), style)), indent));
    }

    fn spans(&mut self, spans: Vec<Span<'static>>, indent: usize) {
        self.lines.push((Line::from(spans), indent));
    }

    fn title(&mut self, text: impl Into<String>, style: Style) {
        self.styled(text, style, 0);
        self.blank();
    }

    fn section(&mut self, heading: impl Into<String>, style: Style) {
        self.blank();
        self.styled(heading, style, 0);
    }

    fn kv(&mut self, label: &'static str, value: impl Into<String>, value_style: Style) {
        self.lines.push((
            kv_line(label, value, value_style, self.theme),
            kv_hanging_indent(label),
        ));
    }

    fn tagged(&mut self, prefix: &'static str, prefix_style: Style, body: String, body_style: Style, indent: usize) {
        self.spans(
            vec![Span::styled(prefix, prefix_style), Span::styled(body, body_style)],
            indent,
        );
    }

    fn restore_warning(&mut self, handle: &str, mid_hex: &str) {
        let h = sanitize_single_line(handle);
        self.blank();
        self.tagged(
            "WARNING: ",
            self.theme.err(),
            format!(
                "RESTORES @{h}'s original identity (member_id {}) — they will inherit all app accounts keyed to @{h}.",
                sanitize_single_line(mid_hex),
            ),
            self.theme.err_text(),
            0,
        );
    }

    fn hints(&mut self, pairs: &[(&str, &str)]) {
        self.blank();
        let mut spans = Vec::with_capacity(pairs.len() * 2);
        for &(key, label) in pairs {
            spans.push(Span::styled(key.to_owned(), self.theme.bright()));
            spans.push(Span::styled(label.to_owned(), self.theme.dim()));
        }
        self.spans(spans, 0);
    }

    fn stale_notice(&mut self, noun: &str) {
        self.styled(
            format!("Selection changed after refresh — move with j/k to pick a {noun}."),
            self.theme.warn_text(),
            0,
        );
    }
}

pub(super) fn render_right_pane(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &TuiState,
    theme: &Theme,
    out: &mut RenderOutput,
) {
    let active_unread = state.active_pen_unread_messages();
    let messages_lbl = if active_unread > 0 {
        format!(" Messages({active_unread}) ")
    } else {
        " Messages ".to_owned()
    };
    let activity_lbl = if state.unread_activity_warn {
        " Activity(!) "
    } else {
        " Activity "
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
        Span::styled(" Details ", tab_style(RightTab::Details, false)),
        Span::styled(" ", theme.base()),
        Span::styled(messages_lbl, tab_style(RightTab::Messages, active_unread > 0)),
        Span::styled(" ", theme.base()),
        Span::styled(activity_lbl, tab_style(RightTab::Activity, state.unread_activity_warn)),
        Span::styled(" ", theme.base()),
    ]);

    let padding = if area.width >= 10 {
        Padding::horizontal(1)
    } else {
        Padding::ZERO
    };
    let inner = Block::default().borders(Borders::ALL).padding(padding).inner(area);
    let wrap_w = usize::from(inner.width).max(1);

    let (pinned_wrapped, lines, osc8_candidates): (
        Vec<Line<'static>>,
        Vec<AnnotatedLine>,
        Vec<PendingOsc8Candidate>,
    ) = match state.right_tab {
        RightTab::Details => {
            let (dlines, cands) = build_details_lines(state, theme, inner.width);
            (Vec::new(), dlines, cands)
        }
        RightTab::Messages => {
            let (pinned_lines, stream_lines) = build_messages_lines(state, theme, inner.width);
            let (wrapped_pin, _) = wrap_annotated_lines_with_offsets(pinned_lines, wrap_w);
            if !wrapped_pin.is_empty()
                && usize::from(inner.height) >= wrapped_pin.len().saturating_add(3)
            {
                (wrapped_pin, stream_lines, Vec::new())
            } else {
                let mut combined: Vec<AnnotatedLine> =
                    wrapped_pin.into_iter().map(|l| (l, 0)).collect();
                combined.extend(stream_lines);
                (Vec::new(), combined, Vec::new())
            }
        }
        RightTab::Activity => (Vec::new(), build_activity_lines(state, theme), Vec::new()),
    };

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
    let is_bottom_tab = matches!(state.right_tab, RightTab::Messages | RightTab::Activity);
    let top_row = if is_bottom_tab {
        max_scroll.saturating_sub(raw_scroll.min(max_scroll))
    } else {
        raw_scroll.min(max_scroll)
    };

    let right_indicator = if paused && max_scroll > 0 && is_bottom_tab {
        Span::styled(" [PAUSED · ↓ new] ", theme.warn())
    } else if max_scroll > 0 {
        if is_bottom_tab && raw_scroll == 0 {
            Span::styled(" ↓ bottom ", theme.dim())
        } else {
            let pct = top_row.saturating_mul(100).checked_div(max_scroll).unwrap_or(100).min(100);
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
                Span::styled(format!("{start_line}-{end_line}/{total_rows} · Shift+K/J "), theme.dim()),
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
        frame.render_widget(
            Paragraph::new(pinned_wrapped).style(theme.base()),
            Rect::new(inner.x, inner.y, inner.width, pinned_h),
        );
    }
    if stream_area.width == 0 || stream_area.height == 0 {
        return;
    }

    for cand in osc8_candidates {
        let end_x = usize::from(cand.x_offset).saturating_add(cand.url.len());
        if end_x <= usize::from(stream_area.width) && cand.line_index < line_starts.len() {
            let visual_row = line_starts[cand.line_index];
            let next_row = line_starts.get(cand.line_index + 1).copied().unwrap_or(total_rows);
            if next_row == visual_row.saturating_add(1)
                && visual_row >= top_row
                && visual_row < top_row.saturating_add(visible_rows)
            {
                out.links.push(Osc8Link {
                    x: stream_area.x.saturating_add(cand.x_offset),
                    y: stream_area.y.saturating_add((visual_row - top_row) as u16),
                    label: cand.url.clone(),
                    url: cand.url,
                    style: cand.style,
                });
            }
        }
    }

    let scroll_y = u16::try_from(top_row).unwrap_or(u16::MAX);
    frame.render_widget(
        Paragraph::new(wrapped_lines).style(theme.base()).scroll((scroll_y, 0)),
        stream_area,
    );
}

fn build_details_lines(
    state: &TuiState,
    theme: &Theme,
    inner_width: u16,
) -> (Vec<AnnotatedLine>, Vec<PendingOsc8Candidate>) {
    let mut b = InspectorBuilder::new(theme);

    if let Some(ref err) = state.snapshot.state_error {
        b.title("State Error", theme.err());
        b.styled(
            format!("Failed loading local state: {}", sanitize_single_line(err)),
            theme.err_text(),
            0,
        );
        b.tagged(
            "[D]",
            theme.bright(),
            " run hogman doctor, or run `hogman doctor --reset-state` in your shell.".to_owned(),
            theme.warn_text(),
            2,
        );
        b.styled(
            "(Backs up unreadable client_state.json while preserving your keys/ directory.)",
            theme.dim(),
            0,
        );
        return (b.lines, Vec::new());
    }

    if !state.snapshot.snapshot_warnings.is_empty() {
        let first = sanitize_single_line(&state.snapshot.snapshot_warnings[0]);
        let suffix = if state.snapshot.snapshot_warnings.len() > 1 {
            format!(" (+{} more — press [D])", state.snapshot.snapshot_warnings.len() - 1)
        } else {
            " — press [D]".to_owned()
        };
        b.tagged(
            "Diagnostics Warning: ",
            theme.warn(),
            format!("{first}{suffix}"),
            theme.warn_text(),
            2,
        );
        b.blank();
    }

    let Some(pen) = state.active_pen_view() else {
        b.styled(
            "No pens found in local state. Run `hogman init` or `hogman knock` in your shell.",
            theme.dim(),
            0,
        );
        return (b.lines, Vec::new());
    };

    let osc8 = match state.focus {
        FocusPanel::Pens => append_pen_overview_lines(&mut b, state, pen, inner_width),
        FocusPanel::Members => {
            match state.selected_member_row() {
                Ok(Some(MemberPanelRow::Member(group))) => {
                    append_member_inspector_lines(&mut b, state, &group)
                }
                Ok(Some(MemberPanelRow::Device(dev))) => {
                    append_device_inspector_lines(&mut b, pen, &dev)
                }
                Ok(None) => b.styled("No active members in this pen.", theme.dim(), 0),
                Err(_) => b.stale_notice("member"),
            }
            Vec::new()
        }
        FocusPanel::Shares => match state.selected_share() {
            Ok(Some(share)) => {
                append_share_inspector_lines(&mut b, pen, share, inner_width).into_iter().collect()
            }
            Ok(None) => {
                b.spans(
                    vec![
                        Span::styled("No shares published. Press ", theme.dim()),
                        Span::styled("[n]", theme.bright()),
                        Span::styled(" to publish a local share.", theme.dim()),
                    ],
                    0,
                );
                Vec::new()
            }
            Err(_) => {
                b.stale_notice("share");
                Vec::new()
            }
        },
        FocusPanel::DoorsRequests => {
            match state.selected_door_row() {
                Ok(Some(row)) => append_door_inspector_lines(&mut b, pen, &row),
                Ok(None) => b.styled("No open doors or pending requests.", theme.dim(), 0),
                Err(_) => b.stale_notice("row"),
            }
            Vec::new()
        }
    };
    (b.lines, osc8)
}

fn append_pen_overview_lines(
    b: &mut InspectorBuilder<'_>,
    state: &TuiState,
    pen: &AdminPenView,
    inner_width: u16,
) -> Vec<PendingOsc8Candidate> {
    let theme = b.theme;
    let pen_name = sanitize_single_line(&pen.pen_name);
    let pen_slug = sanitize_single_line(&pen.pen_slug);
    let pen_status = sanitize_single_line(&pen.status);

    b.title(format!("Pen Overview · {pen_name} ({pen_slug})"), theme.title());
    b.kv("Apex:", sanitize_single_line(&pen.pen_apex), theme.base());
    b.kv("Status:", pen_status.clone(), status_style(&pen_status, theme));

    let role_str = match (pen.local_is_owner, pen.local_is_host) {
        (true, true) => "Owner (sk_owner present) + Active Host",
        (true, false) => "Owner (sk_owner present)",
        (false, true) => "Member + Active Host",
        (false, false) => "Member (personal)",
    };
    b.kv("Local Role:", role_str, if pen.local_is_owner { theme.bright() } else { theme.base() });
    b.kv(
        "Authority:",
        format!("seq {} · owner epoch {} · GMK epoch {}", pen.head_seq, pen.owner_epoch, pen.gmk_epoch),
        theme.base(),
    );
    b.kv(
        "Blind Proxy:",
        pen.proxy_port
            .map_or_else(|| "offline".to_owned(), |p| format!("127.0.0.1:{p} (per-pen PQ SNI proxy)")),
        if pen.proxy_port.is_some() { theme.ok() } else { theme.dim() },
    );

    let (daemon_text, daemon_style) = match state.snapshot.services.daemon.as_ref() {
        Some(s) if s.running => (
            s.pid.map_or_else(|| "OK".to_owned(), |pid| format!("OK (pid {pid})")),
            theme.ok(),
        ),
        Some(s) if s.installed => ("stopped".to_owned(), theme.warn_text()),
        _ if state.snapshot.daemon_running => ("OK (socket ready)".to_owned(), theme.ok()),
        _ => ("offline".to_owned(), theme.warn_text()),
    };
    b.kv("Daemon:", daemon_text, daemon_style);
    b.kv(
        "Counts:",
        format!(
            "{} devices ({} revoked) · {} shares · {} pending",
            pen.members.len(),
            pen.revoked_device_count,
            pen.shares.len(),
            state.pending_count_for_pen(&pen.pen_slug)
        ),
        theme.base(),
    );

    let mut osc8_candidates = Vec::new();
    if !pen.shares.is_empty() {
        b.section(format!("Shares ({}):", pen.shares.len()), theme.dim());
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
            let prefix = format!("  {slug}{}  ", " ".repeat(slug_width.saturating_sub(display_width(&slug))));
            match share.kind {
                HostShareKind::Web | HostShareKind::Folder => {
                    if let Some(url) = build_validated_share_https_url(&share.fqdn) {
                        let line_idx = b.lines.len();
                        b.spans(
                            vec![Span::styled(prefix.clone(), theme.bright()), Span::styled(url.clone(), link_style)],
                            4,
                        );
                        if let Ok(x_offset) = u16::try_from(display_width(&prefix))
                            && usize::from(x_offset).saturating_add(url.len()) <= usize::from(inner_width)
                        {
                            osc8_candidates.push(PendingOsc8Candidate {
                                line_index: line_idx,
                                x_offset,
                                url,
                                style: link_style,
                            });
                        }
                    } else {
                        b.spans(
                            vec![Span::styled(prefix, theme.bright()), Span::styled(sanitize_single_line(&share.fqdn), theme.base())],
                            4,
                        );
                    }
                }
                HostShareKind::Stream => {
                    b.spans(
                        vec![
                            Span::styled(prefix, theme.bright()),
                            Span::styled(sanitize_single_line(&format_stream_connect_cmd(pen, share)), theme.base()),
                        ],
                        4,
                    );
                }
            }
        }
    }

    if let Some(delete_at) = pen.delete_at_unix {
        let rem = format_remaining_ttl(delete_at, crate::ops::unix_now_secs());
        b.blank();
        b.tagged(
            "PENDING DELETE ",
            theme.err(),
            format!("({rem}) — cancel with `hogman pen cancel-delete {pen_slug}`."),
            theme.err_text(),
            2,
        );
    }
    if pen.local_is_owner && pen.self_revokes_since_gmk_rotation > 0 {
        b.blank();
        b.tagged(
            "GMK NOTICE: ",
            theme.warn(),
            format!(
                "{} device(s) left via self-revoke since last GMK rotation (GMK epoch {}).",
                pen.self_revokes_since_gmk_rotation, pen.gmk_epoch
            ),
            theme.warn_text(),
            2,
        );
    }
    if !pen.expiring_cert_grants.is_empty() {
        b.section(format!("Expiring Host CertGrants ({}):", pen.expiring_cert_grants.len()), theme.warn());
        for g in &pen.expiring_cert_grants {
            let days = (g.remaining_secs.max(0) + 43_199) / 86_400;
            b.styled(
                format!("  host {} ({}) — ~{days}d left", abbreviate_hex(&g.host_pubkey_hex, 8, 4), sanitize_single_line(&g.scope)),
                theme.warn_text(),
                2,
            );
        }
    }
    if !pen.auto_renew_audit.is_empty() {
        b.section(format!("Recent Auto-Renewals ({}):", pen.auto_renew_audit.len()), theme.dim());
        for entry in pen.auto_renew_audit.iter().rev().take(3) {
            b.styled(
                format!("  host {} ({}) renewed", abbreviate_hex(&entry.host_pubkey_hex, 8, 4), sanitize_single_line(&entry.scope)),
                theme.ok(),
                2,
            );
        }
    }
    if !pen.staged_recovery_keys.is_empty() {
        b.section("Staged Recovery Keys:", theme.warn());
        for note in &pen.staged_recovery_keys {
            b.styled(format!("  {}", sanitize_single_line(note)), theme.warn_text(), 2);
        }
    }
    if !pen.pending_notices.is_empty() {
        b.section(format!("Pending Notices ({}):", pen.pending_notices.len()), theme.warn());
        for n in &pen.pending_notices {
            let desc = match n.kind.as_str() {
                "new_member_device" => format!(
                    "  New device: @{} / {} ({})",
                    sanitize_single_line(n.handle.as_deref().unwrap_or("?")),
                    sanitize_single_line(n.device_name.as_deref().unwrap_or("?")),
                    sanitize_single_line(n.short_fingerprint.as_deref().unwrap_or("?")),
                ),
                "new_member_device_overflow" => format!("  +{} additional new device notices", n.overflow_count.unwrap_or(0)),
                "hosting_enabled" => "  Hosting enabled on this device".to_owned(),
                other => format!("  {}", sanitize_single_line(other)),
            };
            b.styled(desc, theme.base(), 2);
        }
    }

    b.hints(&[
        ("[o]", " open door  "),
        ("[m]", " DM  "),
        ("[s]", " shout  "),
        ("[r]", " sync  "),
        ("[D]", " doctor  "),
        ("[y]", " copy slug"),
    ]);
    osc8_candidates
}

fn append_member_inspector_lines(
    b: &mut InspectorBuilder<'_>,
    state: &TuiState,
    group: &MemberGroupView,
) {
    let theme = b.theme;
    let handle = sanitize_single_line(&group.handle);
    let mut title = format!("Member · @{handle}");
    if group.is_owner_handle {
        title.push_str(" · OWNER");
    }
    if group.has_this_device {
        title.push_str(" · YOU");
    }
    b.title(title, theme.title());
    let dev_summary = if group.host_count > 0 {
        format!("{} active ({} hosting)", group.devices.len(), group.host_count)
    } else {
        format!("{} active", group.devices.len())
    };
    b.kv("Devices:", dev_summary, theme.base());
    b.kv("Shares:", format!("{} active share(s)", group.total_share_count), theme.base());
    b.section("Enrolled Devices", theme.dim());
    for dev in &group.devices {
        let star = if dev.is_this_device { "*" } else { "" };
        let mut spans = vec![
            Span::styled("  • ", theme.dim()),
            Span::styled(format!("{}{star}", sanitize_single_line(&dev.device_name)), theme.bright()),
        ];
        if dev.is_host {
            spans.push(Span::styled("  [HOST]", theme.ok()));
        }
        spans.push(Span::styled(format!("  ({})", sanitize_single_line(&dev.fingerprint)), theme.dim()));
        b.spans(spans, 4);
    }

    b.blank();
    let toggle_label = if state.is_member_expanded(&group.handle) {
        " collapse devices  "
    } else {
        " expand devices  "
    };
    let mut footer = vec![
        Span::styled("[Enter/Space]", theme.bright()),
        Span::styled(toggle_label, theme.dim()),
        Span::styled("[m]", theme.bright()),
        Span::styled(format!(" DM @{handle}  "), theme.dim()),
    ];
    if state.active_pen_view().is_some_and(|p| p.local_is_owner)
        && !group.is_owner_handle
        && !group.has_this_device
    {
        footer.push(Span::styled("[x]", theme.err_text()));
        footer.push(Span::styled(" kick all  ", theme.dim()));
    }
    footer.push(Span::styled("[y]", theme.bright()));
    footer.push(Span::styled(" copy @handle", theme.dim()));
    b.spans(footer, 0);
}

fn append_device_inspector_lines(
    b: &mut InspectorBuilder<'_>,
    pen: &AdminPenView,
    dev: &AdminMemberView,
) {
    let theme = b.theme;
    let handle = sanitize_single_line(&dev.handle);
    let dev_name = sanitize_single_line(&dev.device_name);
    b.title(format!("Device Inspector · @{handle} / {dev_name}"), theme.title());

    let mut role = if dev.is_host { "[HOST] hosting enabled" } else { "device" }.to_owned();
    if dev.is_this_device {
        role.push_str(" · THIS DEVICE");
    }
    if dev.is_owner_handle {
        role.push_str(" · OWNER HANDLE");
    }
    b.kv("Role:", role, if dev.is_host { theme.bright() } else { theme.base() });
    b.kv("Key ID:", sanitize_single_line(&dev.fingerprint), theme.bright());
    b.kv("Ed25519 Pub:", abbreviate_hex(&dev.device_pubkey_hex, 8, 8), theme.dim());
    let grant_str = match dev.active_cert_grant_expires_at_unix {
        Some(exp) => {
            let rem = format_remaining_ttl(exp, crate::ops::unix_now_secs());
            if dev.auto_renew_enabled { format!("{rem} (auto-renew)") } else { rem }
        }
        None if dev.is_host => "none / expired".to_owned(),
        None => "none (personal device)".to_owned(),
    };
    b.kv(
        "Cert Grant:",
        grant_str,
        if dev.active_cert_grant_expires_at_unix.is_some() { theme.ok() } else { theme.dim() },
    );
    b.kv("Shares:", format!("{} active share(s)", dev.share_count), theme.base());

    b.blank();
    let mut actions = vec![
        Span::styled("[m]", theme.bright()),
        Span::styled(format!(" DM @{handle}  "), theme.dim()),
        Span::styled("[y]", theme.bright()),
        Span::styled(" copy Key ID  ", theme.dim()),
    ];
    if !pen.local_is_owner {
        actions.push(Span::styled("owner-only: kick", theme.dim()));
    } else if dev.is_this_device {
        actions.push(Span::styled("kick blocked (use hogman recover)", theme.dim()));
    } else {
        actions.push(Span::styled("[x]", theme.bright()));
        actions.push(Span::styled(" kick/revoke", theme.dim()));
    }
    b.spans(actions, 0);
}

fn append_share_inspector_lines(
    b: &mut InspectorBuilder<'_>,
    pen: &AdminPenView,
    share: &AdminShareView,
    inner_width: u16,
) -> Option<PendingOsc8Candidate> {
    let theme = b.theme;
    let slug = sanitize_single_line(&share.share_slug);
    let display_name = sanitize_single_line(&share.display_name);
    let (badge, _) = share_status_badge(share, theme);
    b.title(format!("Share Inspector · {slug} ({display_name})"), theme.title());

    let kind_label = match share.kind {
        HostShareKind::Web => format!("Web {badge}"),
        HostShareKind::Folder => format!("Folder {badge}"),
        HostShareKind::Stream => {
            let proto = match share.stream_proto {
                Some(StreamProto::Udp) => "UDP",
                Some(StreamProto::TcpUdp) => "TCP+UDP",
                Some(StreamProto::Tcp) | None => "TCP",
            };
            match share.default_port {
                Some(p) => format!("Listener ({proto} :{p}) {badge}"),
                None => format!("Listener ({proto}) {badge}"),
            }
        }
    };
    b.kv("Kind:", kind_label, theme.bright());

    let mut osc8_candidate = None;
    match share.kind {
        HostShareKind::Stream => {
            b.kv("Connect CLI:", sanitize_single_line(&format_stream_connect_cmd(pen, share)), theme.bright());
            let mode_str = if share.stream_proto.is_some_and(StreamProto::allows_udp) {
                "raw, direct_only=true"
            } else {
                match (share.stream_http_identity, share.stream_allow_relay) {
                    (true, true) => "http_identity, direct_only=false",
                    (true, false) => "http_identity, direct_only=true",
                    (false, true) => "raw, direct_only=false",
                    (false, false) => "raw, direct_only=true",
                }
            };
            b.kv("Listener Mode:", mode_str, theme.base());
        }
        HostShareKind::Web | HostShareKind::Folder => {
            if let Some(url) = build_validated_share_https_url(&share.fqdn) {
                let link_style = theme.ok().add_modifier(Modifier::UNDERLINED);
                b.section("HTTPS URL (OSC 8 clickable):", theme.dim());
                let url_line_idx = b.lines.len();
                b.styled(url.clone(), link_style, 0);
                b.blank();
                if url.len() <= usize::from(inner_width) {
                    osc8_candidate = Some(PendingOsc8Candidate {
                        line_index: url_line_idx,
                        x_offset: 0,
                        url,
                        style: link_style,
                    });
                }
            } else {
                b.kv("FQDN:", sanitize_single_line(&share.fqdn), theme.base());
            }
        }
    }

    let tls_str = match share.kind {
        HostShareKind::Stream => {
            if share.stream_proto.is_some_and(StreamProto::allows_udp) {
                "n/a (Direct-Only ALPN_STREAM QUIC)".to_owned()
            } else {
                "n/a (ALPN_STREAM mutual Ed25519 QUIC)".to_owned()
            }
        }
        HostShareKind::Web | HostShareKind::Folder => share
            .cert_status
            .as_deref()
            .map(sanitize_single_line)
            .unwrap_or_else(|| "unknown".to_owned()),
    };
    b.kv("TLS Status:", tls_str, theme.base());
    let host_suffix = if share.hosted_by_this_device { "(this machine)" } else { "(remote host)" };
    b.kv(
        "Host Device:",
        format!("{} {host_suffix}", sanitize_single_line(&share.host_device_name)),
        if share.hosted_by_this_device { theme.ok() } else { theme.base() },
    );
    let upstream_str = if share.hosted_by_this_device {
        let fallback = if share.kind == HostShareKind::Stream {
            "(configured in local streams.json)"
        } else {
            "(configured in local shares.json)"
        };
        share.upstream_target.as_deref().map(sanitize_single_line).unwrap_or_else(|| fallback.to_owned())
    } else {
        "(local to remote hostd)".to_owned()
    };
    b.kv("Upstream:", upstream_str, theme.dim());
    b.kv(
        "Local Proxy:",
        pen.proxy_port.map_or_else(|| "offline".to_owned(), |p| format!("127.0.0.1:{p}")),
        theme.base(),
    );

    b.blank();
    let copy_what = if share.kind == HostShareKind::Stream { "connect cmd" } else { "URL" };
    let mut actions = Vec::new();
    if share.kind.has_https_url() {
        actions.push(Span::styled("[O]", theme.bright()));
        actions.push(Span::styled(" open in browser  ", theme.dim()));
    }
    actions.extend([
        Span::styled("[y]", theme.bright()),
        Span::styled(format!(" copy {copy_what}  "), theme.dim()),
        Span::styled("[n]", theme.bright()),
        Span::styled(" new share  ", theme.dim()),
    ]);
    if share.kind == HostShareKind::Stream {
        actions.push(Span::styled("manage via hogman listen", theme.dim()));
    } else if share.hosted_by_this_device {
        actions.push(Span::styled("[x]", theme.bright()));
        actions.push(Span::styled(" remove share", theme.dim()));
    } else {
        actions.push(Span::styled("remove on host only", theme.dim()));
    }
    b.spans(actions, 0);
    osc8_candidate
}

fn append_door_inspector_lines(
    b: &mut InspectorBuilder<'_>,
    pen: &AdminPenView,
    row: &DoorPanelRow,
) {
    let theme = b.theme;
    let pen_slug = sanitize_single_line(&pen.pen_slug);
    match row {
        DoorPanelRow::NoDoor => {
            let kind_str = if pen.local_is_owner {
                "JoinPen (owner, streams knocks until closed)"
            } else {
                "AddOwnDevice (member, single-use)"
            };
            b.title(format!("PO Box Door · {pen_slug}"), theme.title());
            b.styled(format!("No door is currently open on '{pen_slug}'."), theme.dim(), 0);
            b.tagged(
                "[o]",
                theme.bright(),
                format!(" open a {kind_str} door (default 1h, max 7d)"),
                theme.base(),
                0,
            );
            b.blank();
            b.styled("Single-door policy: at most one open door per pen per device.", theme.dim(), 0);
        }
        DoorPanelRow::LiveDoor(d) => {
            b.title(
                format!(
                    "● DOOR OPEN · {} · {}",
                    sanitize_single_line(&d.role_label),
                    sanitize_single_line(&d.expires_label)
                ),
                theme.banner(),
            );
            b.kv("Door ID:", abbreviate_hex(&d.window_id_hex, 8, 4), theme.base());
            let buf_val = if d.max_knocks == 1 {
                format!("{} / 1 (single-use)", d.knocks_count)
            } else {
                format!("{} / {} pending", d.knocks_count, d.max_knocks)
            };
            b.kv("Buffer:", buf_val, theme.base());
            b.kv("Origin:", "Live session poller active (2s)", theme.ok());
            b.blank();
            b.spans(
                vec![
                    Span::styled("[o]", theme.bright()),
                    Span::styled(" / ", theme.dim()),
                    Span::styled("[Enter]", theme.bright()),
                    Span::styled(" show full-width borderless hgd1. key band", theme.base()),
                ],
                0,
            );
            b.spans(
                vec![
                    Span::styled("[y]", theme.bright()),
                    Span::styled(" copy 94-char hgd1. key  ", theme.dim()),
                    Span::styled("[c]", theme.bright()),
                    Span::styled(" close door & wipe pending", theme.dim()),
                ],
                0,
            );
        }
        DoorPanelRow::PersistedDoor(d) => {
            let rem = format_remaining_ttl(d.expires_at_unix, crate::ops::unix_now_secs());
            b.title(format!("◐ DOOR OPEN (shell) · {rem}"), theme.banner());
            b.kv("Door ID:", abbreviate_hex(&d.door_id_hex, 8, 4), theme.base());
            b.kv("Origin:", "Opened from shell CLI (pobox_doors.json)", theme.warn_text());
            b.blank();
            b.spans(
                vec![
                    Span::styled("[o]", theme.bright()),
                    Span::styled(" / ", theme.dim()),
                    Span::styled("[Enter]", theme.bright()),
                    Span::styled(" attach live polling & view hgd1. key  ", theme.dim()),
                    Span::styled("[c]", theme.bright()),
                    Span::styled(" close door", theme.dim()),
                ],
                0,
            );
        }
        DoorPanelRow::Request(req) => append_request_inspector_lines(b, pen, req),
    }
}

/// Renders passive details for any of the 5 [`PendingRequestItem`] variants.
/// STRICTLY NEVER displays the 6-digit SAS verification code in passive view (`B1`).
fn append_request_inspector_lines(
    b: &mut InspectorBuilder<'_>,
    pen: &AdminPenView,
    req: &PendingRequestItem,
) {
    type RequestInspectorParts<'a> = (
        &'a str,
        Option<(&'a str, &'a str)>,
        Vec<(&'static str, String, Style)>,
        bool,
        Option<(&'static str, &'static str)>,
        &'a str,
    );
    let theme = b.theme;
    let (title, restore_info, fields, sas_hidden, extra_warn, action_text): RequestInspectorParts<
        '_,
    > = match req {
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
            let (role_str, role_style) = if *is_owner_handle_collision {
                (
                    "[!OWN] OWNER-HANDLE collision (host forced OFF; Step 2 OWNER-HANDLE)",
                    theme.err_text(),
                )
            } else if *wants_host {
                ("[HOST] desktop hosting enabled (Tab for client-only in modal)", theme.bright())
            } else {
                ("device", theme.base())
            };
            (
                "Pending JoinPen Request",
                pending_restore_member_id.as_deref().map(|m| (handle.as_str(), m)),
                vec![
                    ("Handle:", format!("@{}", sanitize_single_line(handle)), theme.bright()),
                    ("New Device:", sanitize_single_line(device_name), theme.base()),
                    ("Role:", role_str.to_owned(), role_style),
                    ("Key ID:", sanitize_single_line(fingerprint), theme.bright()),
                    ("Door ID:", abbreviate_hex(door_id_hex, 8, 4), theme.dim()),
                ],
                true,
                None,
                " verify 6-digit code & approve",
            )
        }
        PendingRequestItem::JoinBackfill {
            door_id_hex,
            handle,
            device_name,
            fingerprint,
            is_owner_handle_collision,
            pending_restore_member_id,
            ..
        } => (
            "Pending Directory Backfill (already active in Layer-0)",
            pending_restore_member_id.as_deref().map(|m| (handle.as_str(), m)),
            vec![
                ("Handle:", format!("@{}", sanitize_single_line(handle)), theme.bright()),
                ("Device:", sanitize_single_line(device_name), theme.base()),
                ("Key ID:", sanitize_single_line(fingerprint), theme.bright()),
                ("Door ID:", abbreviate_hex(door_id_hex, 8, 4), theme.dim()),
            ],
            false,
            is_owner_handle_collision.then_some((
                "Owner-handle collision: ",
                "requires exact OWNER-HANDLE confirmation.",
            )),
            " backfill encrypted directory entry",
        ),
        PendingRequestItem::AddOwnDrop {
            door_id_hex,
            handle,
            device_name,
            fingerprint,
            ..
        } => {
            let (title, action) = if pen.local_is_owner {
                ("Pending Own-Device Request", " verify 6-digit code & approve")
            } else {
                (
                    "Pending AddOwnDevice Request (forward to pen owner)",
                    " verify 6-digit code & forward to owner",
                )
            };
            (
                title,
                None,
                vec![
                    ("Handle:", format!("@{}", sanitize_single_line(handle)), theme.bright()),
                    ("New Device:", sanitize_single_line(device_name), theme.base()),
                    ("Role:", "device (non-host)".to_owned(), theme.base()),
                    ("Key ID:", sanitize_single_line(fingerprint), theme.bright()),
                    ("Door ID:", abbreviate_hex(door_id_hex, 8, 4), theme.dim()),
                ],
                true,
                None,
                action,
            )
        }
        PendingRequestItem::AddOwnBackfill {
            door_id_hex,
            handle,
            device_name,
            fingerprint,
            ..
        } => (
            "Pending Own-Device Directory Backfill (already active in Layer-0)",
            None,
            vec![
                ("Handle:", format!("@{}", sanitize_single_line(handle)), theme.bright()),
                ("Device:", sanitize_single_line(device_name), theme.base()),
                ("Role:", "device (non-host)".to_owned(), theme.base()),
                ("Key ID:", sanitize_single_line(fingerprint), theme.bright()),
                ("Door ID:", abbreviate_hex(door_id_hex, 8, 4), theme.dim()),
            ],
            true,
            None,
            " verify 6-digit code & backfill encrypted directory",
        ),
        PendingRequestItem::OwnerDeviceAdd {
            msg_id_hex,
            authoritative_handle,
            requester_device_name,
            new_device_name,
            fingerprint,
        } => (
            "Pending Owner Device-Add Request (pobox/owner)",
            None,
            vec![
                (
                    "Handle:",
                    format!("@{} (authoritative directory handle)", sanitize_single_line(authoritative_handle)),
                    theme.bright(),
                ),
                (
                    "Via Device:",
                    format!("{} (already verified 6-digit SAS)", sanitize_single_line(requester_device_name)),
                    theme.base(),
                ),
                ("New Device:", sanitize_single_line(new_device_name), theme.base()),
                ("Role:", "device (non-host)".to_owned(), theme.base()),
                ("Key ID:", sanitize_single_line(fingerprint), theme.bright()),
                ("Message ID:", abbreviate_hex(msg_id_hex, 8, 4), theme.dim()),
            ],
            false,
            None,
            " approve or skip device-add request",
        ),
    };

    b.styled(title, theme.warn(), 0);
    if let Some((h, mid)) = restore_info {
        b.restore_warning(h, mid);
    }
    b.blank();
    for (k, v, st) in fields {
        b.kv(k, v, st);
    }
    if let Some((prefix, msg)) = extra_warn {
        b.blank();
        b.tagged(prefix, theme.err(), msg.to_owned(), theme.err_text(), 2);
    }
    b.blank();
    if sas_hidden {
        b.styled("6-digit SAS verification code is hidden in passive view.", theme.warn_text(), 0);
    }
    b.spans(
        vec![
            Span::styled("[a]", theme.bright()),
            Span::styled(" / ", theme.dim()),
            Span::styled("[Enter]", theme.bright()),
            Span::styled(action_text.to_owned(), theme.base()),
        ],
        0,
    );
}

enum StreamItem<'a> {
    Envelope(&'a AdminEnvelopeView),
    SentDm(&'a SentEnvelopeMeta),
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

    if let Some(pinned) = pen
        .pobox_envelopes
        .iter()
        .rev()
        .find(|e| e.pinned && e.lane == EnvelopeLane::Shout && e.app == POBOX_APP_SHOUT)
    {
        let seq_tag = pinned
            .shout_seq
            .map_or_else(|| "PIN".to_owned(), |s| format!("PIN #{s}"));
        let sender = sanitize_single_line(&pinned.sender_handle);
        let body = sanitize_single_line(pinned.body_text.as_deref().unwrap_or(""));
        let pin_indent = display_width(&format!("[{seq_tag}] @{sender}: ")).min(18);
        pinned_header.push((
            Line::from(vec![
                Span::styled(format!("[{seq_tag}] "), theme.banner()),
                Span::styled(format!("@{sender}: "), theme.banner()),
                Span::styled(body, theme.banner()),
            ])
            .style(theme.banner()),
            pin_indent,
        ));
        pinned_header.push((
            Line::from(Span::styled("─".repeat(usize::from(inner_width).max(1)), theme.dim())),
            0,
        ));
    }

    let (tz, tf) = (state.config.timezone, state.config.time_format);
    let msg_gutter = message_gutter_width(tf);
    let notice_gutter = notice_gutter_width(tf);
    let notice_pad = " ".repeat(notice_gutter);

    let mut items: Vec<(i64, u8, usize, StreamItem<'_>)> = Vec::new();
    for (idx, env) in pen.pobox_envelopes.iter().enumerate() {
        if env.app != POBOX_APP_DM && env.app != POBOX_APP_SHOUT && !state.config.show_app_envelopes
        {
            continue;
        }
        items.push((env.sent_at_unix, 0, idx, StreamItem::Envelope(env)));
    }
    if let Some(sent_dms) = state.snapshot.sent_dms_by_pen.get(&pen.pen_slug) {
        for (idx, dm) in sent_dms.iter().enumerate() {
            items.push((dm.sent_at_unix, 1, idx, StreamItem::SentDm(dm)));
        }
    }
    items.sort_by_key(|(ts, kind_order, idx, _)| (*ts, *kind_order, *idx));

    for (pos, (_, _, _, item)) in items.into_iter().enumerate() {
        if pos > 0 {
            lines.push((Line::from(""), 0));
        }
        match item {
            StreamItem::Envelope(env) => {
                let ts = format_unix_hhmm(env.sent_at_unix, tz, tf);
                let sender = sanitize_single_line(&env.sender_handle);
                if env.lane == EnvelopeLane::Shout && env.app == POBOX_APP_SHOUT {
                    lines.push((
                        Line::from(vec![
                            Span::styled(format!("{ts}  "), theme.dim()),
                            Span::styled("SHOUT   ", theme.warn()),
                            Span::styled(format!("@{sender}: "), theme.bright()),
                            Span::styled(sanitize_single_line(env.body_text.as_deref().unwrap_or("")), theme.warn_text()),
                        ]),
                        msg_gutter,
                    ));
                } else if env.app == POBOX_APP_DM {
                    lines.push((
                        Line::from(vec![
                            Span::styled(format!("{ts}  "), theme.dim()),
                            Span::styled("DM <-   ", theme.ok()),
                            Span::styled(format!("@{sender}: "), theme.bright()),
                            Span::styled(sanitize_single_line(env.body_text.as_deref().unwrap_or("")), theme.base()),
                        ]),
                        msg_gutter,
                    ));
                } else {
                    let app = sanitize_single_line(&env.app);
                    let short_id: String = sanitize_single_line(&env.msg_id_hex).chars().take(8).collect();
                    lines.push((
                        Line::from(vec![
                            Span::styled(format!("{ts}  "), theme.dim()),
                            Span::styled(format!("[APP {app} {short_id}] "), theme.warn()),
                            Span::styled(format!("from @{sender} ({})", format_bytes_brief(env.size_bytes)), theme.base()),
                        ]),
                        notice_gutter,
                    ));
                    lines.push((
                        Line::from(Span::styled(
                            format!("{notice_pad}app envelope (never rendered raw; inspect with `hogman inbox read`)"),
                            theme.dim(),
                        )),
                        notice_gutter,
                    ));
                }
            }
            StreamItem::SentDm(dm) => {
                let ts = format_unix_hhmm(dm.sent_at_unix, tz, tf);
                lines.push((
                    Line::from(vec![
                        Span::styled(format!("{ts}  "), theme.dim()),
                        Span::styled("DM ->   ", theme.dim()),
                        Span::styled(format!("You to @{}: ", sanitize_single_line(&dm.recipient)), theme.dim()),
                        Span::styled(sanitize_single_line(&dm.body_text), theme.base()),
                    ]),
                    msg_gutter,
                ));
            }
        }
    }

    if lines.is_empty() {
        lines.push((Line::from(Span::styled("No messages in this pen yet.", theme.dim())), 0));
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

    let (tz, tf) = (state.config.timezone, state.config.time_format);
    let gutter = activity_gutter_width(tf);
    let mut out: Vec<AnnotatedLine> = Vec::with_capacity(state.log_lines.len() * 2);
    for entry in &state.log_lines {
        let repeat_span = (entry.repeat_count > 1)
            .then(|| Span::styled(format!(" (×{})", entry.repeat_count), theme.dim()));
        if !out.is_empty() && entry.text.starts_with("  ") {
            let sub_style = match entry.level {
                LogLevel::Error => theme.err_text(),
                LogLevel::Warn => theme.warn_text(),
                LogLevel::Ok => theme.base(),
                LogLevel::Info => theme.dim(),
            };
            let mut spans = vec![
                Span::styled(" ".repeat(gutter), theme.dim()),
                Span::styled(sanitize_single_line(entry.text.trim_start()), sub_style),
            ];
            if let Some(rep) = repeat_span {
                spans.push(rep);
            }
            out.push((Line::from(spans), gutter));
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
        if let Some(rep) = repeat_span {
            spans.push(rep);
        }
        out.push((Line::from(spans), gutter));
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
