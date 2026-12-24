//! Right main pane renderer (`Details`, `Messages`, `Activity`) with deterministic pre-wrapping
//! and exact post-draw OSC 8 hyperlink placement.

use hogman_dag::{GameProtocol, HostShareKind};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph};

use crate::daemon::{AdminMemberView, AdminPenView, AdminShareView};

use super::super::osc8::{Osc8Link, build_validated_share_https_url};
use super::super::pobox_door::format_remaining_ttl;
use super::super::sanitize::sanitize_single_line;
use super::super::state::{
    DoorPanelRow, FocusPanel, LogLevel, PendingRequestItem, RightTab, TuiState,
};
use super::super::theme::Theme;
use super::panels::share_status_badge;
use super::{RenderOutput, kv_line, status_style, wrap_lines_with_offsets};

struct PendingOsc8Candidate {
    line_index: usize,
    url: String,
    style: Style,
}

pub(super) fn render_right_pane(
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

    let inner_width = area.width.saturating_sub(2);
    let inner_height = area.height.saturating_sub(2);

    let (lines, osc8_candidate): (Vec<Line<'static>>, Option<PendingOsc8Candidate>) =
        match state.right_tab {
            RightTab::Details => build_details_lines(state, theme, inner_width),
            RightTab::Messages => (build_messages_lines(state, theme), None),
            RightTab::Activity => (build_activity_lines(state, theme), None),
        };

    // Deterministically word-wrap BEFORE rendering and render Paragraph WITHOUT `.wrap(...)` so
    // `total_rows`, `max_scroll`, and `osc8_candidate`'s visual row match the rendered cells 1:1.
    let wrap_w = usize::from(inner_width).max(1);
    let (wrapped_lines, line_starts) = wrap_lines_with_offsets(lines, wrap_w);
    let total_rows = wrapped_lines.len();
    let visible_rows = usize::from(inner_height);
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
        && cand.line_index < line_starts.len()
    {
        let visual_row = line_starts[cand.line_index];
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
    let para = Paragraph::new(wrapped_lines)
        .style(theme.base())
        .scroll((scroll_y, 0));
    frame.render_widget(para, inner);
}

fn build_details_lines(
    state: &TuiState,
    theme: &Theme,
    inner_width: u16,
) -> (Vec<Line<'static>>, Option<PendingOsc8Candidate>) {
    let mut lines: Vec<Line<'static>> = Vec::new();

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

fn append_pen_overview_lines(
    lines: &mut Vec<Line<'static>>,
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

fn append_device_inspector_lines(
    lines: &mut Vec<Line<'static>>,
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

fn append_share_inspector_lines(
    lines: &mut Vec<Line<'static>>,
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

fn append_door_inspector_lines(
    lines: &mut Vec<Line<'static>>,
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
            let buf_val = if d.max_knocks == 1 {
                format!("{} / 1 (single-use)", d.knocks_count)
            } else {
                format!("{} / {} pending", d.knocks_count, d.max_knocks)
            };
            lines.push(kv_line("Pending buffer:", buf_val, theme.base(), theme));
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
                "Press [y] to copy the 94-char hgd1. key · [c] to close door & wipe pending.",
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
                "Press [o] or [Enter] to attach live polling & view hgd1. key · [c] to close door now.",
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

fn build_messages_lines(state: &TuiState, theme: &Theme) -> Vec<Line<'static>> {
    let mut lines: Vec<Line<'static>> = Vec::new();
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

fn build_activity_lines(state: &TuiState, theme: &Theme) -> Vec<Line<'static>> {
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
