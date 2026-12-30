//! Unit, `TestBackend` rendering, security-invariant, and mock-registry integration tests for
//! the `lazygit`-style `hogman vt100` console.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEventKind, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::style::Color;

use hogman_dag::pobox::DoorKind;
use hogman_dag::{Ed25519PublicKey, GameProtocol, HostShareKind};

use crate::daemon::{
    AdminAgentResultView, AdminDashboardSnapshot, AdminInboxMessageView, AdminMemberView,
    AdminPenView, AdminSealedSecretView, AdminShareView,
};
use crate::service::{ServiceKind, ServicePlatform, ServiceStatus};

use super::app::{
    AttachDoorOutcome, BgApplyOutcome, BgTaskResult, DoorController, DoorEvent, DoorFuture,
    DoorKnockDecision, DoorKnockResolution, KeyAction, PassiveApprovalsResult,
    RAPID_BURST_COOLDOWN, RAPID_BURST_ENTER_GAP, RAPID_BURST_KEY_GAP, RapidBurstPasteGuard,
    apply_action_report, apply_bg_task_result, apply_passive_approvals_result,
    apply_snapshot_if_current, check_tui_panicked, drain_door_events_at, emit_bell,
    execute_open_share_in_browser_with, handle_key_event_at, handle_key_event_with_burst_guard_at,
    handle_paste_event, push_tracing_line, resolve_copy_payload, resolve_open_share_url,
    stop_input_reader_and_restore,
};
use super::commands::{
    ActionReport, CommandContext, ModalConfirmDecision, check_pen_mutable,
    evaluate_modal_confirmation, execute_commit_add_own_forward, execute_commit_join_approval,
    execute_commit_owner_device_add, execute_kick_device, execute_refresh_approvals,
    execute_send_dm, execute_send_shout, format_in_flight_interrupt_warning,
};
use super::config::{
    Vt100ClipboardMode, Vt100Config, Vt100DefaultPanel, Vt100DefaultTab, Vt100ThemePreset,
    Vt100TimeFormat, Vt100Timezone,
};
use super::osc8::{
    Osc8Link, build_validated_share_https_url, emit_osc8_links, validate_osc8_https_url,
};
use super::render::{
    RenderOutput, abbreviate_hex, format_unix_time_in_tz, kv_line, render, render_with_output,
    render_with_output_at, wrap_line_to_width, wrap_line_with_hanging_indent,
};
use super::sanitize::{
    escape_live_input_preserving_spaces, format_safe_error, sanitize_multiline,
    sanitize_single_line,
};
use super::state::{
    ActiveDoorView, CONFIRM_ENTER_DEBOUNCE, ComposeMode, DoorTtlPreset, FocusPanel, LogLevel,
    MAX_INPUT_BYTES, ModalInput, ModalInputInsert, ModalState, NewShareField, PenPendingApprovals,
    PendingDoorKnockView, PendingRequestItem, PersistedDoorBanner, RightTab, ServiceHealthSummary,
    TuiSnapshot, TuiState, load_tui_snapshot, pen_total_message_items,
};
use super::theme::Theme;

const SAMPLE_DOOR_KEY_94: &str = "hgd1.9kLmN2pQrStUvWxYzA1b2C.3dEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhI.4jKlMnOpQrStUvWxYzA1b2";

fn render_with_output_to_terminal_at(
    width: u16,
    height: u16,
    state: &TuiState,
    theme: &Theme,
    now: Instant,
) -> (Terminal<TestBackend>, RenderOutput) {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("test terminal");
    let mut out = RenderOutput::default();
    terminal
        .draw(|frame| {
            out = render_with_output_at(frame, state, theme, now);
        })
        .expect("draw frame");
    (terminal, out)
}

fn render_with_output_to_terminal(
    width: u16,
    height: u16,
    state: &TuiState,
    theme: &Theme,
) -> (Terminal<TestBackend>, RenderOutput) {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("test terminal");
    let mut out = RenderOutput::default();
    terminal
        .draw(|frame| {
            out = render_with_output(frame, state, theme);
        })
        .expect("draw frame");
    (terminal, out)
}

fn render_to_terminal(
    width: u16,
    height: u16,
    state: &TuiState,
    theme: &Theme,
) -> Terminal<TestBackend> {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("test terminal");
    terminal
        .draw(|frame| render(frame, state, theme))
        .expect("draw frame");
    terminal
}

fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
    terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect()
}

fn buffer_rows(terminal: &Terminal<TestBackend>) -> Vec<String> {
    let buf = terminal.backend().buffer();
    let area = buf.area;
    let mut rows = Vec::with_capacity(usize::from(area.height));
    for y in 0..area.height {
        let mut line = String::with_capacity(usize::from(area.width));
        for x in 0..area.width {
            line.push_str(buf.cell((x, y)).expect("cell").symbol());
        }
        rows.push(line);
    }
    rows
}

fn press(state: &mut TuiState, code: KeyCode, now: Instant) -> KeyAction {
    handle_key_event_at(state, code, KeyModifiers::NONE, KeyEventKind::Press, now)
}

fn type_str(state: &mut TuiState, s: &str, now: Instant) {
    for ch in s.chars() {
        let _ = handle_key_event_at(
            state,
            KeyCode::Char(ch),
            KeyModifiers::NONE,
            KeyEventKind::Press,
            now,
        );
    }
}

fn sample_service(kind: ServiceKind, running: bool, pid: Option<u32>) -> ServiceStatus {
    ServiceStatus {
        kind,
        platform: ServicePlatform::current(),
        label: kind.service_name().to_owned(),
        unit_path: "/tmp/service.unit".to_owned(),
        installed: true,
        running,
        enabled: true,
        pid,
        detail: if running { "running" } else { "stopped" }.to_owned(),
    }
}

fn sample_populated_state() -> TuiState {
    let snapshot = TuiSnapshot {
        dashboard: AdminDashboardSnapshot {
            pens: vec![AdminPenView {
                group_id_hex: "11".repeat(32),
                pen_slug: "homepen".to_owned(),
                pen_apex: "p.example.net".to_owned(),
                pen_name: "Home Pen".to_owned(),
                status: "active".to_owned(),
                owner_epoch: 1,
                gmk_epoch: 2,
                head_seq: 12,
                proxy_port: Some(43210),
                local_is_owner: true,
                owner_vault_sealed: false,
                local_is_host: true,
                self_revokes_since_gmk_rotation: 0,
                staged_recovery_keys: Vec::new(),
                pending_notices: Vec::new(),
                delete_at_unix: None,
                revoked_device_count: 1,
                members: vec![
                    AdminMemberView {
                        handle: "alice".to_owned(),
                        device_name: "laptop".to_owned(),
                        device_pubkey_hex: "aa".repeat(32),
                        is_host: true,
                        fingerprint: "AAAA-AAAA-AAAA-AAAA".to_owned(),
                        is_this_device: true,
                        is_owner_handle: true,
                        active_cert_grant_expires_at_unix: Some(
                            crate::ops::unix_now_secs() + 80 * 86_400,
                        ),
                        auto_renew_enabled: true,
                        share_count: 1,
                        stream_service_count: 0,
                    },
                    AdminMemberView {
                        handle: "alice".to_owned(),
                        device_name: "owner-ipad".to_owned(),
                        device_pubkey_hex: "cc".repeat(32),
                        is_host: false,
                        fingerprint: "CCCC-CCCC-CCCC-CCCC".to_owned(),
                        is_this_device: false,
                        is_owner_handle: true,
                        active_cert_grant_expires_at_unix: None,
                        auto_renew_enabled: false,
                        share_count: 0,
                        stream_service_count: 0,
                    },
                    AdminMemberView {
                        handle: "bob".to_owned(),
                        device_name: "nas-box".to_owned(),
                        device_pubkey_hex: "bb".repeat(32),
                        is_host: true,
                        fingerprint: "BBBB-BBBB-BBBB-BBBB".to_owned(),
                        is_this_device: false,
                        is_owner_handle: false,
                        active_cert_grant_expires_at_unix: Some(
                            crate::ops::unix_now_secs() + 70 * 86_400,
                        ),
                        auto_renew_enabled: true,
                        share_count: 2,
                        stream_service_count: 0,
                    },
                    AdminMemberView {
                        handle: "carol".to_owned(),
                        device_name: "carol-phone".to_owned(),
                        device_pubkey_hex: "dd".repeat(32),
                        is_host: false,
                        fingerprint: "DDDD-DDDD-DDDD-DDDD".to_owned(),
                        is_this_device: false,
                        is_owner_handle: false,
                        active_cert_grant_expires_at_unix: None,
                        auto_renew_enabled: false,
                        share_count: 0,
                        stream_service_count: 0,
                    },
                ],
                shares: vec![
                    AdminShareView {
                        share_slug: "photos".to_owned(),
                        fqdn: "photos--homepen.p.example.net".to_owned(),
                        display_name: "Family Photos".to_owned(),
                        kind: HostShareKind::Web,
                        game_proto: None,
                        default_port: None,
                        stream_http_identity: false,
                        stream_allow_relay: false,
                        host_pubkey_hex: "aa".repeat(32),
                        host_device_name: "laptop".to_owned(),
                        hosted_by_this_device: true,
                        upstream_target: Some("http://127.0.0.1:8080".to_owned()),
                        cert_status: Some("ready".to_owned()),
                    },
                    AdminShareView {
                        share_slug: "wiki".to_owned(),
                        fqdn: "wiki--homepen.p.example.net".to_owned(),
                        display_name: "Wiki".to_owned(),
                        kind: HostShareKind::Folder,
                        game_proto: None,
                        default_port: None,
                        stream_http_identity: false,
                        stream_allow_relay: false,
                        host_pubkey_hex: "bb".repeat(32),
                        host_device_name: "nas-box".to_owned(),
                        hosted_by_this_device: false,
                        upstream_target: None,
                        cert_status: Some("minting".to_owned()),
                    },
                    AdminShareView {
                        share_slug: "mc".to_owned(),
                        fqdn: "mc--homepen.p.example.net".to_owned(),
                        display_name: "Minecraft".to_owned(),
                        kind: HostShareKind::Game,
                        game_proto: Some(GameProtocol::Tcp),
                        default_port: Some(25565),
                        stream_http_identity: false,
                        stream_allow_relay: false,
                        host_pubkey_hex: "bb".repeat(32),
                        host_device_name: "nas-box".to_owned(),
                        hosted_by_this_device: false,
                        upstream_target: None,
                        cert_status: None,
                    },
                ],
                inbox_messages: Vec::new(),
                sealed_secrets: Vec::new(),
                agent_results: Vec::new(),
                expiring_cert_grants: Vec::new(),
                auto_renew_audit: Vec::new(),
            }],
            applied_mutations: Vec::new(),
            warnings: Vec::new(),
        },
        default_pen: Some("homepen".to_owned()),
        services: ServiceHealthSummary {
            daemon: Some(sample_service(ServiceKind::Daemon, true, Some(1010))),
            legacy_hostd: None,
        },
        daemon_running: true,
        ..TuiSnapshot::default()
    };
    let mut state = TuiState::new(Some("homepen".to_owned()), snapshot);
    state.push_log(LogLevel::Ok, "Synced 'homepen': seq=12.");
    state
}

fn sample_multi_pen_state() -> TuiState {
    let make_pen = |slug: &str, name: &str, is_owner: bool| AdminPenView {
        group_id_hex: "22".repeat(32),
        pen_slug: slug.to_owned(),
        pen_apex: "p.example.net".to_owned(),
        pen_name: name.to_owned(),
        status: "active".to_owned(),
        owner_epoch: 1,
        gmk_epoch: 1,
        head_seq: 5,
        proxy_port: Some(41000),
        local_is_owner: is_owner,
        owner_vault_sealed: false,
        local_is_host: false,
        self_revokes_since_gmk_rotation: 0,
        staged_recovery_keys: Vec::new(),
        pending_notices: Vec::new(),
        delete_at_unix: None,
        revoked_device_count: 0,
        members: vec![AdminMemberView {
            handle: "owner".to_owned(),
            device_name: format!("{slug}-dev"),
            device_pubkey_hex: "aa".repeat(32),
            is_host: false,
            fingerprint: "AAAA-1111-2222-3333".to_owned(),
            is_this_device: true,
            is_owner_handle: is_owner,
            active_cert_grant_expires_at_unix: None,
            auto_renew_enabled: false,
            share_count: 0,
            stream_service_count: 0,
        }],
        shares: Vec::new(),
        inbox_messages: Vec::new(),
        sealed_secrets: Vec::new(),
        agent_results: Vec::new(),
        expiring_cert_grants: Vec::new(),
        auto_renew_audit: Vec::new(),
    };
    let snapshot = TuiSnapshot {
        dashboard: AdminDashboardSnapshot {
            pens: vec![
                make_pen("pen-a", "Pen A", true),
                make_pen("pen-b", "Pen B", false),
            ],
            applied_mutations: Vec::new(),
            warnings: Vec::new(),
        },
        default_pen: Some("pen-a".to_owned()),
        daemon_running: true,
        ..TuiSnapshot::default()
    };
    TuiState::new(Some("pen-a".to_owned()), snapshot)
}

fn sample_knock(id: &str, sas: &str, wants_host: bool) -> PendingDoorKnockView {
    PendingDoorKnockView {
        knock_id: id.to_owned(),
        door_id_hex: "01".repeat(16),
        door_kind: DoorKind::JoinPen,
        handle: "dave".to_owned(),
        device_name: "tablet".to_owned(),
        fingerprint: "1122-3344-5566-7788".to_owned(),
        wants_host,
        sas_code: sas.to_owned(),
        warning: None,
        is_owner_own_device: false,
        pending_restore_member_id: None,
    }
}

fn sample_door_view(knocks: Vec<PendingDoorKnockView>) -> ActiveDoorView {
    ActiveDoorView {
        window_id_hex: "01".repeat(16),
        pen_slug: "homepen".to_owned(),
        door_code: SAMPLE_DOOR_KEY_94.to_owned(),
        door_kind: DoorKind::JoinPen,
        role_label: "JoinPen".to_owned(),
        expires_label: "58m left".to_owned(),
        knocks_count: knocks.len() as u64,
        max_knocks: 10,
        pending_knocks: knocks,
    }
}

#[derive(Debug, Default)]
struct QueueDoorController {
    events: VecDeque<DoorEvent>,
}

impl DoorController for QueueDoorController {
    fn open<'a>(
        &'a mut self,
        _pen_slug: &'a str,
        _ttl_secs: i64,
        _max_drops: u8,
        _own_device: bool,
    ) -> DoorFuture<'a, anyhow::Result<ActiveDoorView>> {
        Box::pin(async { anyhow::bail!("unused") })
    }

    fn attach<'a>(
        &'a mut self,
        _pen_slug: &'a str,
        _door_id_hex: &'a str,
    ) -> DoorFuture<'a, anyhow::Result<AttachDoorOutcome>> {
        Box::pin(async { Ok(AttachDoorOutcome::MissingLocalSecret) })
    }

    fn close<'a>(
        &'a mut self,
        _pen_slug: Option<&'a str>,
        _explicit_door_id: Option<&'a str>,
    ) -> DoorFuture<'a, anyhow::Result<String>> {
        Box::pin(async { Ok("Closed.".to_owned()) })
    }

    fn resolve_knock<'a>(
        &'a mut self,
        _decision: DoorKnockDecision,
    ) -> DoorFuture<'a, anyhow::Result<DoorKnockResolution>> {
        Box::pin(async { Ok(DoorKnockResolution::Declined) })
    }

    fn poll_event(&mut self) -> Option<DoorEvent> {
        self.events.pop_front()
    }

    fn shutdown<'a>(&'a mut self) -> DoorFuture<'a, Option<anyhow::Result<String>>> {
        Box::pin(async { None })
    }
}

// ---------------------------------------------------------------------------
// 1. Sanitization & ANSI / BiDi Bomb Protection
// ---------------------------------------------------------------------------

#[test]
fn sanitize_strips_all_ansi_bombs_and_bidi_controls() {
    let cases = [
        ("\x1b[31mred\x1b[0m", "red"),
        ("\x1b[2J\x1b[?1049hhi", "hi"),
        ("\u{009B}31;1mboom\u{009B}0m", "boom"),
        ("\x1b]52;c;ZXZpbA==\x07safe", "safe"),
        (
            "\x1b]8;;https://evil.example\x1b\\link\x1b]8;;\x1b\\",
            "link",
        ),
        ("\u{009D}0;title\u{009C}ok", "ok"),
        ("\x1bPq#0;2;0;0;0\x1b\\after", "after"),
        ("\x1bXsos-payload\x1b\\after", "after"),
        ("\x1b^pm-payload\x1b\\after", "after"),
        ("\x1b_apc-payload\x1b\\after", "after"),
        ("\x1bcreset", "reset"),
        ("\x1b(0graph\x1b(B", "graph"),
        (
            "a\u{202E}b\u{2066}c\u{200B}d\u{2028}e",
            "a\\u{202e}b\\u{2066}c\\u{200b}d\\u{2028}e",
        ),
        ("laptop\u{200B}", "laptop\\u{200b}"),
        ("bell\x07bs\x08", "bell\\u{7}bs\\u{8}"),
        ("truncated\x1b[31", "truncated"),
        ("stray\x1b", "stray"),
    ];
    for (input, expected) in cases {
        let out = sanitize_single_line(input);
        assert_eq!(out, expected, "input={input:?}");
        assert!(!out.contains('\x1b'));
        assert!(!out.contains('\x07'));
        assert!(!out.contains('\u{009B}'));
        assert!(!out.contains('\u{009D}'));
        assert!(!out.contains('\u{202E}'));
        assert!(!out.contains('\u{200B}'));
    }
}

#[test]
fn sanitize_multiline_strips_cross_line_osc_and_expands_tabs() {
    let raw = "first\tcol\r\n\x1b]52;c;\nHIDDEN_PAYLOAD\x07visible\nlast";
    let lines = sanitize_multiline(raw);
    assert_eq!(lines, vec!["first  col", "visible", "last"]);
}

#[test]
fn format_safe_error_preserves_trusted_suffix_after_unterminated_osc() {
    let err = "\x1b]52;c;unterminated_payload";
    let formatted = format_safe_error("Sync failed", err);
    assert_eq!(formatted, "Sync failed: ");
    let with_suffix = format!("Sync failed ({}) — retry later", sanitize_single_line(err));
    assert!(with_suffix.ends_with(" — retry later"));
    let mut state = sample_populated_state();
    state.push_log(LogLevel::Error, &with_suffix);
    assert_eq!(state.log_lines.last().unwrap().text, with_suffix);
}

#[test]
fn render_strips_ansi_bombs_from_all_untrusted_fields_and_escapes_zwsp() {
    let bomb = "\x1b[31m\x1b]52;c;ZXZpbA==\x07\u{009B}2J\u{009D}0;t\u{009C}\u{202E}\u{200B}SAFE";
    let mut state = sample_populated_state();
    let pen = &mut state.snapshot.dashboard.pens[0];
    pen.pen_name = bomb.to_owned();
    pen.members[0].handle = bomb.to_owned();
    pen.members[0].device_name = "laptop\u{200b}".to_owned();
    pen.shares[0].display_name = bomb.to_owned();
    pen.inbox_messages.push(AdminInboxMessageView {
        kind_label: "direct_text".to_owned(),
        sender_handle: bomb.to_owned(),
        sender_pubkey_hex: "bb".repeat(32),
        msg_id_hex: "11".repeat(16),
        sent_at_unix: 1_700_000_000,
        shout_seq: None,
        body_text: bomb.to_owned(),
        pinned: false,
    });
    state.push_log(LogLevel::Info, bomb);
    state.expand_member(bomb);
    let member_keys = state.member_panel_keys();
    state
        .panel_state_mut(FocusPanel::Members)
        .select_index(0, &member_keys);

    for (focus, tab) in [
        (FocusPanel::Pens, RightTab::Details),
        (FocusPanel::Members, RightTab::Details),
        (FocusPanel::Shares, RightTab::Details),
        (FocusPanel::Pens, RightTab::Messages),
        (FocusPanel::Pens, RightTab::Activity),
    ] {
        state.focus = focus;
        state.set_right_tab(tab);
        let term = render_to_terminal(120, 36, &state, &Theme::amber());
        let rendered = buffer_text(&term);
        for forbidden in [
            '\x1b', '\x07', '\u{009B}', '\u{009D}', '\u{202E}', '\u{200B}',
        ] {
            assert!(
                !rendered.contains(forbidden),
                "forbidden char {forbidden:?} leaked in focus={focus:?} tab={tab:?}"
            );
        }
        assert!(rendered.contains("SAFE"));
        if focus == FocusPanel::Members && tab == RightTab::Details {
            assert!(
                rendered.contains("laptop\\u{200b}"),
                "expected escaped U+200B in member/device view:\n{rendered}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Layout, Responsive Breakpoints, Tiny Fallback, & NO_COLOR
// ---------------------------------------------------------------------------

#[test]
fn render_all_sizes_and_tiny_fallback_without_panic() {
    let theme = Theme::amber();
    let empty = TuiState::new(None, TuiSnapshot::default());
    let mut pop = sample_populated_state();
    pop.active_door = Some(sample_door_view(vec![sample_knock("k1", "654-321", false)]));
    pop.queued_door_knocks
        .push_back(sample_knock("k1", "654-321", false));
    pop.sync_all_panel_selections();

    // Every size including 0x0, 30x8, 30x10, 50x16, 64x16, 80x24, 120x36 must render cleanly.
    for (w, h) in [
        (0, 0),
        (30, 8),
        (30, 10),
        (50, 16),
        (64, 16),
        (80, 24),
        (120, 36),
    ] {
        let _ = render_to_terminal(w, h, &empty, &theme);
        let _ = render_to_terminal(w, h, &pop, &theme);
    }

    // At 80x24: compact brand `[HÖGMAN]`, `D:OK` (no `H:`), `Doors/Reqs`, and right-priority badges intact!
    let term80 = render_to_terminal(80, 24, &pop, &theme);
    let rows80 = buffer_rows(&term80);
    assert!(
        rows80[0].contains("[HÖGMAN]"),
        "expected compact brand at 80 cols: {:?}",
        rows80[0]
    );
    assert!(
        rows80[0].contains("D:OK") && !rows80[0].contains("H:"),
        "compact top bar must show unified D:OK without legacy H: indicator: {:?}",
        rows80[0]
    );
    assert!(
        rows80[0].contains("[DOOR OPEN · 58m]"),
        "right-priority DOOR OPEN badge must NOT clip at 80x24: {:?}",
        rows80[0]
    );
    assert!(
        rows80[0].contains("[1 PENDING]"),
        "right-priority PENDING badge must NOT clip at 80x24: {:?}",
        rows80[0]
    );
    let text80 = buffer_text(&term80);
    assert!(
        text80.contains("Doors/Reqs"),
        "expected compact rail title Doors/Reqs at 80x24:\n{text80}"
    );

    // At 120x36: full brand `[HÖGMAN VT100]`, `daemon:OK` (no `hostd:`), `Doors & Requests`.
    let term120 = render_to_terminal(120, 36, &pop, &theme);
    let rows120 = buffer_rows(&term120);
    assert!(rows120[0].contains("[HÖGMAN VT100]"));
    assert!(rows120[0].contains("daemon:OK") && !rows120[0].contains("hostd:"));
    let text120 = buffer_text(&term120);
    assert!(text120.contains("Doors & Requests"));
    assert!(text120.contains("[1] Pens"));
    assert!(text120.contains("[2] Members"));
    assert!(text120.contains("[3] Shares"));
    assert!(text120.contains("Details"));
    assert!(text120.contains("Messages"));
    assert!(text120.contains("Activity"));
}

#[test]
fn top_bar_shows_gmk_badge_for_owner_only() {
    let theme = Theme::amber();
    let mut state = sample_multi_pen_state();
    state.snapshot.dashboard.pens[0].self_revokes_since_gmk_rotation = 2;
    let owner_rows = buffer_rows(&render_to_terminal(120, 24, &state, &theme));
    assert!(
        owner_rows[0].contains("[GMK!]"),
        "owner with self-revokes must see [GMK!]: {:?}",
        owner_rows[0]
    );

    state.snapshot.dashboard.pens[0].self_revokes_since_gmk_rotation = 0;
    let zero_rows = buffer_rows(&render_to_terminal(120, 24, &state, &theme));
    assert!(!zero_rows[0].contains("[GMK!]"));

    // Switch to non-owner pen-b even if count > 0 -> must NOT show [GMK!].
    state.select_pen("pen-b");
    state.snapshot.dashboard.pens[1].self_revokes_since_gmk_rotation = 3;
    let mem_rows = buffer_rows(&render_to_terminal(120, 24, &state, &theme));
    assert!(!mem_rows[0].contains("[GMK!]"));
}

#[test]
fn render_monochrome_emits_no_rgb_colors_across_workspace_and_modals() {
    let mono = Theme::monochrome();
    let mut state = sample_populated_state();
    state.active_door = Some(sample_door_view(Vec::new()));
    let now = Instant::now();

    let modals = vec![
        None,
        Some(ModalState::Help),
        Some(ModalState::OpenDoorLive {
            pen_slug: "homepen".to_owned(),
        }),
        Some(ModalState::ApproveKnock {
            pen_slug: "homepen".to_owned(),
            door_id_hex: "01".repeat(16),
            knock_id: "02".repeat(16),
            door_kind: DoorKind::JoinPen,
            handle: "dave".to_owned(),
            device_name: "tablet".to_owned(),
            fingerprint: "1122-3344-5566-7788".to_owned(),
            wants_host: false,
            client_only: false,
            sas_code: "654-321".to_owned(),
            is_owner_handle_collision: false,
            pending_restore_member_id: None,
            from_live_door: true,
            input: ModalInput::default(),
            error: None,
        }),
    ];

    for m in modals {
        state.modal = m;
        let (term, _) = render_with_output_to_terminal_at(120, 36, &state, &mono, now);
        for cell in term.backend().buffer().content() {
            assert!(
                !matches!(cell.fg, Color::Rgb(..)),
                "unexpected fg RGB in monochrome mode: {:?}",
                cell.fg
            );
            assert!(
                !matches!(cell.bg, Color::Rgb(..)),
                "unexpected bg RGB in monochrome mode: {:?}",
                cell.bg
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Post-Draw OSC 8 Hyperlinks (Web/Folder Only, Never Game, Cleared Under Modals)
// ---------------------------------------------------------------------------

#[test]
fn osc8_validates_and_emits_exact_https_sequence() {
    let valid_fqdn = "photos--homepen.p.example.net";
    let url = build_validated_share_https_url(valid_fqdn).expect("valid fqdn");
    assert_eq!(url, "https://photos--homepen.p.example.net");
    assert!(validate_osc8_https_url(&url));

    for bad_fqdn in [
        "",
        "localhost",
        "bad..example.net",
        "-bad.example.net",
        "bad-.example.net",
        "BAD.example.net",
        "a.example.net:443",
        "a.example.net/path",
        "a.example.net?x=1",
        "a.example.net#frag",
        "user@a.example.net",
        "a.example.net\x1b[31m",
    ] {
        assert_eq!(build_validated_share_https_url(bad_fqdn), None);
    }

    for bad_url in [
        "http://photos.example.net",
        "https://",
        "https://a.example.net\x1b]52;c;xx\x07",
        "https://a.example.net\x07",
        "https://a.example.net\n",
        "https://a.example.net;id=1",
        "https://a.example.net\\evil",
        "https://a.example.net space",
    ] {
        assert!(!validate_osc8_https_url(bad_url));
    }

    let theme = Theme::amber();
    let link = Osc8Link {
        x: 2,
        y: 5,
        url: url.clone(),
        label: url.clone(),
        style: theme.ok(),
    };
    let mut out = Vec::new();
    emit_osc8_links(&mut out, &[link]).expect("emit valid");
    let emitted = String::from_utf8(out).expect("utf8");
    assert!(emitted.contains(&format!("\x1b]8;;{url}\x1b\\{url}\x1b]8;;\x1b\\")));

    // Mismatched label != url or http:// emits nothing.
    let mut out = Vec::new();
    emit_osc8_links(
        &mut out,
        &[
            Osc8Link {
                x: 0,
                y: 0,
                url: url.clone(),
                label: "https://spoof.example".to_owned(),
                style: theme.ok(),
            },
            Osc8Link {
                x: 0,
                y: 1,
                url: "http://insecure.example".to_owned(),
                label: "http://insecure.example".to_owned(),
                style: theme.ok(),
            },
        ],
    )
    .expect("emit invalid skipped");
    assert!(out.is_empty());
}

#[test]
fn osc8_web_folder_emitted_game_never_emitted_and_modals_clear_all_links() {
    let theme = Theme::amber();
    let now = Instant::now();
    let mut state = sample_populated_state();
    state.focus = FocusPanel::Shares;

    // 1. Web share (`photos`) emits validated OSC 8 link and zero ESC bytes in Ratatui buffer.
    let (term_web, out_web) = render_with_output_to_terminal(120, 36, &state, &theme);
    assert_eq!(out_web.links.len(), 1);
    assert_eq!(
        out_web.links[0].url,
        "https://photos--homepen.p.example.net"
    );
    assert!(!buffer_text(&term_web).contains('\x1b'));

    // 2. Folder share (`wiki`) also emits validated OSC 8 link.
    let _ = press(&mut state, KeyCode::Char('j'), now);
    let (_, out_folder) = render_with_output_to_terminal(120, 36, &state, &theme);
    assert_eq!(out_folder.links.len(), 1);
    assert_eq!(
        out_folder.links[0].url,
        "https://wiki--homepen.p.example.net"
    );

    // 3. Game/UDP listener (`mc`) MUST NEVER emit an OSC 8 link or https:// URL; shows `hogman connect`.
    let _ = press(&mut state, KeyCode::Char('j'), now);
    let (term_game, out_game) = render_with_output_to_terminal(120, 36, &state, &theme);
    assert!(
        out_game.links.is_empty(),
        "HostShareKind::Game must NEVER emit OSC 8 links: {:?}",
        out_game.links
    );
    let game_text = buffer_text(&term_game);
    assert!(game_text.contains("hogman connect --pen homepen mc"));
    assert!(!game_text.contains("https://mc--homepen.p.example.net"));

    // 4. Back to Web share + open ANY modal -> `out.links` MUST be unconditionally empty!
    let _ = press(&mut state, KeyCode::Char('g'), now);
    state.open_modal_at(ModalState::Help, now);
    let (term_modal, out_modal) = render_with_output_to_terminal(120, 36, &state, &theme);
    assert!(
        out_modal.links.is_empty(),
        "open modal must unconditionally clear all OSC 8 links"
    );
    assert!(!buffer_text(&term_modal).contains('\x1b'));
}

#[test]
fn pen_overview_emits_osc8_links_for_web_folder_not_game_stream_and_clears_on_modal() {
    let theme = Theme::amber();
    let now = Instant::now();
    let mut state = sample_populated_state();
    // Append a Stream share alongside Web (`photos`), Folder (`wiki`), and Game (`mc`).
    state.snapshot.dashboard.pens[0].shares.push(AdminShareView {
        share_slug: "rpc".to_owned(),
        fqdn: "rpc--homepen.p.example.net".to_owned(),
        display_name: "RPC Stream".to_owned(),
        kind: HostShareKind::Stream,
        game_proto: None,
        default_port: None,
        stream_http_identity: true,
        stream_allow_relay: false,
        host_pubkey_hex: "aa".repeat(32),
        host_device_name: "nas-box".to_owned(),
        hosted_by_this_device: false,
        upstream_target: None,
        cert_status: None,
    });
    // Default landing focus is `[1] Pens` (`Pen Overview`).
    state.focus = FocusPanel::Pens;

    let (term, out) = render_with_output_to_terminal(140, 40, &state, &theme);
    let text = buffer_text(&term);
    assert!(!text.contains('\x1b'));
    assert!(text.contains("Shares (4):"), "overview:\n{text}");
    assert!(
        text.contains("hogman connect --pen homepen mc"),
        "UDP/Game listener must render connect command:\n{text}"
    );
    assert!(
        text.contains("hogman connect --pen homepen rpc"),
        "TCP listener must render connect command:\n{text}"
    );
    assert!(
        !text.contains("https://mc--homepen"),
        "Game share must NEVER emit https:// URL:\n{text}"
    );
    assert!(
        !text.contains("https://rpc--homepen"),
        "Stream share must NEVER emit https:// URL:\n{text}"
    );

    // Exactly 2 OSC 8 links (Web `photos` + Folder `wiki`), NEVER Game or Stream!
    let link_urls: Vec<&str> = out.links.iter().map(|l| l.url.as_str()).collect();
    assert_eq!(
        link_urls,
        vec![
            "https://photos--homepen.p.example.net",
            "https://wiki--homepen.p.example.net",
        ]
    );
    // Every OSC 8 link must align 1:1 with the exact rendered cells in the buffer.
    let rows = buffer_rows(&term);
    for link in &out.links {
        let target_row = &rows[usize::from(link.y)];
        let col_slice: String = target_row.chars().skip(usize::from(link.x)).collect();
        assert!(
            col_slice.starts_with(&link.url),
            "Pen Overview OSC 8 link at ({}, {}) must align with {:?}, got row {:?}",
            link.x,
            link.y,
            link.url,
            target_row
        );
    }

    // Opening ANY modal must clear all Pen Overview OSC 8 links unconditionally.
    state.open_modal_at(ModalState::Help, now);
    let (term_modal, out_modal) = render_with_output_to_terminal(140, 40, &state, &theme);
    assert!(
        out_modal.links.is_empty(),
        "open modal must clear Pen Overview OSC 8 links: {:?}",
        out_modal.links
    );
    assert!(!buffer_text(&term_modal).contains('\x1b'));
}

// ---------------------------------------------------------------------------
// 4. B1 Invariant: 6-Digit SAS Hidden in Passive View, Shown Only in ApproveKnock
// ---------------------------------------------------------------------------

#[test]
fn b1_sas_hidden_in_passive_list_and_details_shown_only_in_approve_modal() {
    let theme = Theme::amber();
    let now = Instant::now();
    let mut state = sample_populated_state();
    state.active_door = Some(sample_door_view(vec![sample_knock("k1", "654-321", false)]));
    state
        .queued_door_knocks
        .push_back(sample_knock("k1", "654-321", false));
    state.focus = FocusPanel::DoorsRequests;
    state.sync_all_panel_selections();
    // Move selection to the pending knock row (index 1, after the LiveDoor row).
    let _ = press(&mut state, KeyCode::Char('j'), now);

    // Passive list + Details inspector MUST NOT contain the 6-digit SAS code.
    let passive_text = buffer_text(&render_to_terminal(120, 36, &state, &theme));
    assert!(passive_text.contains("[KNK]"));
    assert!(passive_text.contains("dave"));
    assert!(passive_text.contains("hidden in passive view"));
    assert!(
        !passive_text.contains("654-321") && !passive_text.contains("6 5 4 - 3 2 1"),
        "B1 violated: 6-digit SAS leaked into passive view:\n{passive_text}"
    );

    // Pressing `a` opens `ApproveKnock` modal showing prominent double-framed `VERIFY CODE:  6 5 4 - 3 2 1`.
    let _ = press(&mut state, KeyCode::Char('a'), now);
    assert!(matches!(state.modal, Some(ModalState::ApproveKnock { .. })));
    let (term_early, _) = render_with_output_to_terminal_at(
        120,
        36,
        &state,
        &theme,
        now + Duration::from_millis(100),
    );
    let modal_early_text = buffer_text(&term_early);
    assert!(
        modal_early_text.contains("VERIFY CODE:  6 5 4 - 3 2 1"),
        "expected prominent spaced SAS in ApproveKnock modal:\n{modal_early_text}"
    );
    assert!(
        modal_early_text.contains("Wait 500ms"),
        "expected debounce state rendered during first 500ms:\n{modal_early_text}"
    );
}

// ---------------------------------------------------------------------------
// 5. Keymap, Key-Stable Selection, & Allowlisted OSC 52 Copy (`y`)
// ---------------------------------------------------------------------------

#[test]
fn keymap_navigation_focus_tabs_scrolling_and_k_is_never_kick() {
    let now = Instant::now();
    let mut state = sample_populated_state();

    // 1..4 & Tab/BackTab focus panels; focusing [4] triggers passive RefreshApprovals.
    assert_eq!(state.focus, FocusPanel::Pens);
    assert_eq!(press(&mut state, KeyCode::Char('2'), now), KeyAction::None);
    assert_eq!(state.focus, FocusPanel::Members);
    assert_eq!(press(&mut state, KeyCode::Tab, now), KeyAction::None);
    assert_eq!(state.focus, FocusPanel::Shares);
    assert_eq!(
        press(&mut state, KeyCode::Tab, now),
        KeyAction::RefreshApprovals {
            pen_slug: "homepen".to_owned(),
            auto_handle_recovery: false,
        }
    );
    assert_eq!(state.focus, FocusPanel::DoorsRequests);
    assert_eq!(press(&mut state, KeyCode::BackTab, now), KeyAction::None);
    assert_eq!(state.focus, FocusPanel::Shares);

    // In [2] Members: `j` moves down, `k` strictly moves UP and NEVER opens KickDevice!
    let _ = press(&mut state, KeyCode::Char('2'), now);
    let _ = press(&mut state, KeyCode::Char('j'), now);
    assert_eq!(state.panel_state(FocusPanel::Members).selected_index, 1);
    let _ = press(&mut state, KeyCode::Char('k'), now);
    assert_eq!(state.panel_state(FocusPanel::Members).selected_index, 0);
    assert!(state.modal.is_none(), "k must NEVER trigger KickDevice");

    // `[` / `]` switch right tabs and clear unread badges.
    state.unread_messages = 3;
    state.unread_activity_warn = true;
    let _ = press(&mut state, KeyCode::Char(']'), now);
    assert_eq!(state.right_tab, RightTab::Messages);
    assert_eq!(state.unread_messages, 0);
    let _ = press(&mut state, KeyCode::Char(']'), now);
    assert_eq!(state.right_tab, RightTab::Activity);
    assert!(!state.unread_activity_warn);
    let _ = press(&mut state, KeyCode::Char('['), now);
    assert_eq!(state.right_tab, RightTab::Messages);

    // Ctrl-U / Ctrl-D & J / K scroll right pane and toggle paused indicator.
    let _ = handle_key_event_at(
        &mut state,
        KeyCode::Char('u'),
        KeyModifiers::CONTROL,
        KeyEventKind::Press,
        now,
    );
    assert!(state.right_scroll_paused[RightTab::Messages.index()]);
    let _ = handle_key_event_at(
        &mut state,
        KeyCode::Char('d'),
        KeyModifiers::CONTROL,
        KeyEventKind::Press,
        now,
    );
    assert!(!state.right_scroll_paused[RightTab::Messages.index()]);

    // `D` focuses Activity and returns RunDoctor; `r` returns SyncPen.
    assert_eq!(
        press(&mut state, KeyCode::Char('D'), now),
        KeyAction::RunDoctor
    );
    assert_eq!(state.right_tab, RightTab::Activity);
    assert_eq!(
        press(&mut state, KeyCode::Char('r'), now),
        KeyAction::SyncPen {
            pen_slug: "homepen".to_owned(),
        }
    );
}

#[test]
fn key_stable_selection_tracks_reorders_and_fails_closed_on_removal() {
    let now = Instant::now();
    let mut state = sample_populated_state();
    state.focus = FocusPanel::Shares;
    // Select `wiki` (index 1).
    let _ = press(&mut state, KeyCode::Char('j'), now);
    assert_eq!(
        state
            .panel_state(FocusPanel::Shares)
            .selected_key
            .as_deref(),
        Some("share:wiki--homepen.p.example.net")
    );

    // Reorder shares so `wiki` moves to index 0 -> selection tracks `wiki`!
    let mut reordered = state.snapshot.clone();
    reordered.dashboard.pens[0].shares.swap(0, 1);
    state.apply_snapshot(reordered);
    assert_eq!(state.panel_state(FocusPanel::Shares).selected_index, 0);
    assert!(!state.panel_state(FocusPanel::Shares).stale_disappeared);
    assert_eq!(state.selected_share().unwrap().unwrap().share_slug, "wiki");

    // Remove `wiki` completely -> `stale_disappeared` blocks `x` (remove) and `y` (copy) fail-closed!
    let mut removed = state.snapshot.clone();
    removed.dashboard.pens[0]
        .shares
        .retain(|s| s.share_slug != "wiki");
    state.apply_snapshot(removed);
    assert!(state.panel_state(FocusPanel::Shares).stale_disappeared);
    let _ = press(&mut state, KeyCode::Char('x'), now);
    assert!(
        state.modal.is_none(),
        "stale selection must refuse RemoveShare modal"
    );
    assert!(resolve_copy_payload(&state).is_err());

    // Moving cursor explicitly clears stale state and selects live share cleanly.
    let _ = press(&mut state, KeyCode::Char('j'), now);
    assert!(!state.panel_state(FocusPanel::Shares).stale_disappeared);
    assert!(state.selected_share().unwrap().is_some());
}

#[test]
fn copy_y_allowlist_for_all_panels_and_live_door_band() {
    let now = Instant::now();
    let mut state = sample_populated_state();

    // [1] Pens -> pen slug
    state.focus = FocusPanel::Pens;
    assert_eq!(resolve_copy_payload(&state).unwrap().0, "homepen");

    // [2] Members -> @handle on member row, Key ID fingerprint on expanded device row
    state.focus = FocusPanel::Members;
    assert_eq!(resolve_copy_payload(&state).unwrap().0, "@alice");
    let _ = press(&mut state, KeyCode::Enter, now); // expand @alice
    let _ = press(&mut state, KeyCode::Char('j'), now); // select laptop
    assert_eq!(
        resolve_copy_payload(&state).unwrap().0,
        "AAAA-AAAA-AAAA-AAAA"
    );

    // [3] Shares -> Web HTTPS URL, Game connect CLI (never https://)
    state.focus = FocusPanel::Shares;
    assert_eq!(
        resolve_copy_payload(&state).unwrap().0,
        "https://photos--homepen.p.example.net"
    );
    let _ = press(&mut state, KeyCode::Char('G'), now); // Jump to `mc` (UDP/Game listener)
    assert_eq!(
        resolve_copy_payload(&state).unwrap().0,
        "hogman connect --pen homepen mc"
    );

    // [4] Doors & Requests -> LiveDoor copies `hgd1.` key; PersistedDoor fails closed; Request copies Key ID.
    state.focus = FocusPanel::DoorsRequests;
    state.snapshot.open_doors_by_pen.insert(
        "homepen".to_owned(),
        PersistedDoorBanner {
            door_id_hex: "01".repeat(16),
            expires_at_unix: crate::ops::unix_now_secs() + 3600,
        },
    );
    state.sync_all_panel_selections();
    assert!(
        resolve_copy_payload(&state)
            .unwrap_err()
            .contains("Shell-opened door key")
    );

    state.active_door = Some(sample_door_view(vec![sample_knock("k1", "111-222", false)]));
    state
        .queued_door_knocks
        .push_back(sample_knock("k1", "111-222", false));
    state.sync_all_panel_selections();
    assert_eq!(resolve_copy_payload(&state).unwrap().0, SAMPLE_DOOR_KEY_94);

    // Inside OpenDoorLive modal -> pressing `y` yields CopyToClipboard with `hgd1.` key!
    state.open_modal_at(
        ModalState::OpenDoorLive {
            pen_slug: "homepen".to_owned(),
        },
        now,
    );
    assert_eq!(
        press(&mut state, KeyCode::Char('y'), now),
        KeyAction::CopyToClipboard {
            payload: SAMPLE_DOOR_KEY_94.to_owned(),
            label: "hgd1. door key (clear clipboard after use; SAS still protects join)".to_owned(),
        }
    );
    state.close_modal();

    // Moving to pending knock row copies request fingerprint (never SAS!).
    let _ = press(&mut state, KeyCode::Char('j'), now);
    assert_eq!(
        resolve_copy_payload(&state).unwrap().0,
        "1122-3344-5566-7788"
    );
}

// ---------------------------------------------------------------------------
// 6. Confirmation Gates, Debounce, Repeat Rejection, & Exact Escalation Tokens
// ---------------------------------------------------------------------------

#[test]
fn confirmation_debounce_repeat_rejection_and_exact_tokens() {
    let t0 = Instant::now();
    let mut state = sample_populated_state();
    state.focus = FocusPanel::Members;

    // 0. Pressing `x` on the owner's own member row (`@alice`) refuses whole-member kick cleanly
    //    and instructs expanding to select a specific secondary device!
    let _ = press(&mut state, KeyCode::Char('x'), t0);
    assert!(state.modal.is_none());
    assert!(
        state
            .log_lines
            .iter()
            .any(|l| l.text.contains("Cannot kick owner handle as a whole")),
        "pressing x on owner member row must refuse whole-member kick"
    );
    let _ = press(&mut state, KeyCode::Enter, t0);
    assert!(state.is_member_expanded("alice"));

    // 1. Self-kick of active owner device (`alice / laptop`, index 1) is strictly blocked!
    let _ = press(&mut state, KeyCode::Char('j'), t0);
    let _ = press(&mut state, KeyCode::Char('x'), t0);
    assert!(state.modal.is_none());
    assert!(state.log_lines.iter().any(|l| {
        l.text
            .contains("Cannot kick this active owner device — use hogman recover")
    }));

    // 2. Secondary owner-handle device (`owner-ipad`, index 2) requires exact case-sensitive `KICK`!
    let _ = press(&mut state, KeyCode::Char('j'), t0);
    let _ = press(&mut state, KeyCode::Char('x'), t0);
    assert!(matches!(
        state.modal,
        Some(ModalState::KickDevice {
            require_exact_kick: true,
            ..
        })
    ));
    // Repeat keystrokes inside confirmation modal are ignored!
    let _ = handle_key_event_at(
        &mut state,
        KeyCode::Char('K'),
        KeyModifiers::NONE,
        KeyEventKind::Repeat,
        t0 + CONFIRM_ENTER_DEBOUNCE,
    );
    if let Some(ModalState::KickDevice { ref input, .. }) = state.modal {
        assert!(
            input.text.is_empty(),
            "Repeat must be blocked in confirm modal"
        );
    }
    // Typing `y` + Enter MUST fail on owner-handle device!
    type_str(&mut state, "y", t0 + CONFIRM_ENTER_DEBOUNCE);
    assert_eq!(
        press(&mut state, KeyCode::Enter, t0 + CONFIRM_ENTER_DEBOUNCE),
        KeyAction::None
    );
    assert!(state.modal.is_some());

    // Typing exact `KICK` within < 500ms is debounced!
    state.close_modal();
    let _ = press(&mut state, KeyCode::Char('x'), t0);
    type_str(&mut state, "KICK", t0 + Duration::from_millis(100));
    assert_eq!(
        press(&mut state, KeyCode::Enter, t0 + Duration::from_millis(200)),
        KeyAction::None
    );
    assert!(state.modal.is_some(), "Enter < 500ms must be debounced");

    // Repeat Enter >= 500ms is ALSO rejected!
    assert_eq!(
        handle_key_event_at(
            &mut state,
            KeyCode::Enter,
            KeyModifiers::NONE,
            KeyEventKind::Repeat,
            t0 + CONFIRM_ENTER_DEBOUNCE,
        ),
        KeyAction::None
    );
    assert!(state.modal.is_some());

    // Real Press Enter >= 500ms succeeds with exact 64-hex pubkey!
    assert_eq!(
        press(&mut state, KeyCode::Enter, t0 + CONFIRM_ENTER_DEBOUNCE),
        KeyAction::KickDevice {
            pen_slug: "homepen".to_owned(),
            device_pubkey_hex: "cc".repeat(32),
            target_summary: "@alice / owner-ipad".to_owned(),
        }
    );

    // 3. Hosting `[HOST]` device (`bob / nas-box`) ALSO requires exact `KICK`!
    let _ = press(&mut state, KeyCode::Char('j'), t0); // @bob member row
    let _ = press(&mut state, KeyCode::Enter, t0); // expand @bob
    let _ = press(&mut state, KeyCode::Char('j'), t0); // nas-box
    let _ = press(&mut state, KeyCode::Char('x'), t0);
    assert!(matches!(
        state.modal,
        Some(ModalState::KickDevice {
            require_exact_kick: true,
            is_host: true,
            ..
        })
    ));
    assert!(matches!(
        evaluate_modal_confirmation(state.modal.as_ref().unwrap(), "y"),
        ModalConfirmDecision::Invalid(_)
    ));
    assert!(matches!(
        evaluate_modal_confirmation(state.modal.as_ref().unwrap(), "kick"),
        ModalConfirmDecision::Invalid(_)
    ));
    assert_eq!(
        evaluate_modal_confirmation(state.modal.as_ref().unwrap(), "KICK"),
        ModalConfirmDecision::Confirmed
    );
    state.close_modal();

    // 4. Non-host, non-owner device (`carol / carol-phone`) accepts `y`, `yes`, or `KICK`!
    let _ = press(&mut state, KeyCode::Char('j'), t0); // @carol member row
    let _ = press(&mut state, KeyCode::Enter, t0); // expand @carol
    let _ = press(&mut state, KeyCode::Char('j'), t0); // carol-phone
    let _ = press(&mut state, KeyCode::Char('x'), t0);
    assert!(matches!(
        state.modal,
        Some(ModalState::KickDevice {
            require_exact_kick: false,
            ..
        })
    ));
    assert_eq!(
        evaluate_modal_confirmation(state.modal.as_ref().unwrap(), "y"),
        ModalConfirmDecision::Confirmed
    );
    assert_eq!(
        evaluate_modal_confirmation(state.modal.as_ref().unwrap(), "yes"),
        ModalConfirmDecision::Confirmed
    );
    assert_eq!(
        evaluate_modal_confirmation(state.modal.as_ref().unwrap(), "KICK"),
        ModalConfirmDecision::Confirmed
    );
    assert!(matches!(
        evaluate_modal_confirmation(state.modal.as_ref().unwrap(), ""),
        ModalConfirmDecision::Invalid(_)
    ));
    state.close_modal();

    // 5. ApproveKnock (`wants_host=true`) approves directly with `y` + Enter (default-on desktop
    //    hosting, no `SERVER` escalation!), and `Tab` toggles `client_only` before confirming!
    let srv_knock = ModalState::ApproveKnock {
        pen_slug: "homepen".to_owned(),
        door_id_hex: "01".repeat(16),
        knock_id: "02".repeat(16),
        door_kind: DoorKind::JoinPen,
        handle: "dave".to_owned(),
        device_name: "srv-box".to_owned(),
        fingerprint: "1122-3344-5566-7788".to_owned(),
        wants_host: true,
        client_only: false,
        sas_code: "957-115".to_owned(),
        is_owner_handle_collision: false,
        pending_restore_member_id: None,
        from_live_door: true,
        input: ModalInput::new("y"),
        error: None,
    };
    state.open_modal_at(srv_knock, t0);
    let t1 = t0 + CONFIRM_ENTER_DEBOUNCE;
    assert_eq!(
        press(&mut state, KeyCode::Enter, t1),
        KeyAction::ResolveLiveKnock {
            pen_slug: "homepen".to_owned(),
            door_id_hex: "01".repeat(16),
            decision: DoorKnockDecision::Approve {
                door_id_hex: "01".repeat(16),
                knock_id: "02".repeat(16),
                client_only: false,
                confirm_owner_handle: false,
                confirm_restore_handle: None,
            },
        }
    );
    // Re-open and press Tab to toggle `client_only=true`, then confirm!
    let srv_knock_co = ModalState::ApproveKnock {
        pen_slug: "homepen".to_owned(),
        door_id_hex: "01".repeat(16),
        knock_id: "02".repeat(16),
        door_kind: DoorKind::JoinPen,
        handle: "dave".to_owned(),
        device_name: "srv-box".to_owned(),
        fingerprint: "1122-3344-5566-7788".to_owned(),
        wants_host: true,
        client_only: false,
        sas_code: "957-115".to_owned(),
        is_owner_handle_collision: false,
        pending_restore_member_id: None,
        from_live_door: true,
        input: ModalInput::new("y"),
        error: None,
    };
    state.open_modal_at(srv_knock_co, t1);
    assert_eq!(press(&mut state, KeyCode::Tab, t1), KeyAction::None);
    assert_eq!(
        press(&mut state, KeyCode::Enter, t1 + CONFIRM_ENTER_DEBOUNCE),
        KeyAction::ResolveLiveKnock {
            pen_slug: "homepen".to_owned(),
            door_id_hex: "01".repeat(16),
            decision: DoorKnockDecision::Approve {
                door_id_hex: "01".repeat(16),
                knock_id: "02".repeat(16),
                client_only: true,
                confirm_owner_handle: false,
                confirm_restore_handle: None,
            },
        }
    );

    // 6. ApproveBackfill: normal vs owner-handle collision.
    let bf_normal = ModalState::ApproveBackfill {
        pen_slug: "homepen".to_owned(),
        door_id_hex: "01".repeat(16),
        knock_id: "03".repeat(16),
        handle: "dave".to_owned(),
        device_name: "laptop".to_owned(),
        fingerprint: "1122-3344-5566-7788".to_owned(),
        is_owner_handle_collision: false,
        pending_restore_member_id: None,
        input: ModalInput::default(),
        error: None,
    };
    assert_eq!(
        evaluate_modal_confirmation(&bf_normal, "y"),
        ModalConfirmDecision::Confirmed
    );
    let bf_collision = ModalState::ApproveBackfill {
        pen_slug: "homepen".to_owned(),
        door_id_hex: "01".repeat(16),
        knock_id: "03".repeat(16),
        handle: "dave".to_owned(),
        device_name: "laptop".to_owned(),
        fingerprint: "1122-3344-5566-7788".to_owned(),
        is_owner_handle_collision: true,
        pending_restore_member_id: None,
        input: ModalInput::default(),
        error: None,
    };
    assert!(matches!(
        evaluate_modal_confirmation(&bf_collision, "y"),
        ModalConfirmDecision::Invalid(_)
    ));
    assert_eq!(
        evaluate_modal_confirmation(&bf_collision, "OWNER-HANDLE"),
        ModalConfirmDecision::Confirmed
    );
}

// ---------------------------------------------------------------------------
// 7. Bracketed Paste Guards & 4 KiB Cap (`N3`)
// ---------------------------------------------------------------------------

#[test]
fn n3_modal_input_4kib_cap_single_warning_and_paste_guards() {
    let now = Instant::now();

    // 1. ModalInput 4 KiB cap emits SaturatedFirst once, then SaturatedRepeat silently.
    let mut input = ModalInput::default();
    for _ in 0..MAX_INPUT_BYTES {
        assert_eq!(input.insert_char('a'), ModalInputInsert::Inserted);
    }
    assert_eq!(input.insert_char('b'), ModalInputInsert::SaturatedFirst);
    assert_eq!(input.insert_char('c'), ModalInputInsert::SaturatedRepeat);
    assert_eq!(input.text.len(), MAX_INPUT_BYTES);

    // 2. Bracketed paste is STRICTLY BLOCKED inside confirmation modals!
    let mut state = sample_populated_state();
    state.open_modal_at(
        ModalState::KickDevice {
            pen_slug: "homepen".to_owned(),
            handle: "carol".to_owned(),
            device_name: "carol-phone".to_owned(),
            device_pubkey_hex: "dd".repeat(32),
            fingerprint: "DDDD-DDDD-DDDD-DDDD".to_owned(),
            is_host: false,
            is_owner_handle: false,
            require_exact_kick: false,
            input: ModalInput::default(),
            error: None,
        },
        now,
    );
    handle_paste_event(&mut state, "KICK");
    if let Some(ModalState::KickDevice { ref input, .. }) = state.modal {
        assert!(input.text.is_empty());
    }
    assert!(
        state
            .log_lines
            .iter()
            .any(|l| l.text.contains("Paste disabled during confirmation"))
    );

    // 3. Inside ComposeMessage: multi-line paste rejected, oversize rejected, ZWSP bomb rejected,
    //    and clean single-line paste with ANSI escapes sanitized safely.
    state.open_modal_at(
        ModalState::ComposeMessage {
            pen_slug: "homepen".to_owned(),
            is_owner: true,
            mode: ComposeMode::Shout,
            active_field: super::state::ComposeField::Body,
            recipient: ModalInput::default(),
            body: ModalInput::default(),
            pinned: false,
            error: None,
        },
        now,
    );
    handle_paste_event(&mut state, "line1\nline2");
    assert_eq!(
        state
            .modal
            .as_mut()
            .unwrap()
            .active_input_mut()
            .unwrap()
            .text,
        ""
    );

    let huge = format!("{}\x1b[31m", "x".repeat(MAX_INPUT_BYTES + 1));
    handle_paste_event(&mut state, &huge);
    assert_eq!(
        state
            .modal
            .as_mut()
            .unwrap()
            .active_input_mut()
            .unwrap()
            .text,
        ""
    );

    let zwsp_bomb = "\u{200b}".repeat(600);
    assert!(zwsp_bomb.len() <= MAX_INPUT_BYTES);
    handle_paste_event(&mut state, &zwsp_bomb);
    assert_eq!(
        state
            .modal
            .as_mut()
            .unwrap()
            .active_input_mut()
            .unwrap()
            .text,
        ""
    );

    handle_paste_event(&mut state, "hello \x1b[31mworld\u{200b}");
    assert_eq!(
        state
            .modal
            .as_mut()
            .unwrap()
            .active_input_mut()
            .unwrap()
            .text,
        "hello world\\u{200b}"
    );
}

// ---------------------------------------------------------------------------
// 8. Fail-Closed Mutation Guards on Lifecycle States
// ---------------------------------------------------------------------------

#[test]
fn mutation_guards_block_frozen_quarantined_pending_delete_and_pending_but_allow_close() {
    let now = Instant::now();
    let cases = [
        ("pending_delete", 12u64),
        ("frozen(seq=5)", 5u64),
        ("quarantined(revoked)", 12u64),
        ("pending", 0u64),
    ];

    for (status, head_seq) in cases {
        let mut state = sample_populated_state();
        state.snapshot.dashboard.pens[0].status = status.to_owned();
        state.snapshot.dashboard.pens[0].head_seq = head_seq;
        state.snapshot.open_doors_by_pen.insert(
            "homepen".to_owned(),
            PersistedDoorBanner {
                door_id_hex: "01".repeat(16),
                expires_at_unix: crate::ops::unix_now_secs() + 3600,
            },
        );
        assert!(
            check_pen_mutable(&state.snapshot.dashboard.pens[0]).is_err(),
            "status={status} head_seq={head_seq} must fail closed"
        );

        // o, a, x, n, m, s must all be blocked (zero modals opened).
        for (panel, key) in [
            (FocusPanel::Pens, KeyCode::Char('o')),
            (FocusPanel::DoorsRequests, KeyCode::Char('a')),
            (FocusPanel::Members, KeyCode::Char('x')),
            (FocusPanel::Shares, KeyCode::Char('n')),
            (FocusPanel::Pens, KeyCode::Char('m')),
            (FocusPanel::Pens, KeyCode::Char('s')),
        ] {
            state.focus = panel;
            let act = press(&mut state, key, now);
            assert_eq!(act, KeyAction::None, "key={key:?} status={status}");
            assert!(
                state.modal.is_none(),
                "key={key:?} on status={status} must NOT open modal"
            );
        }

        // `c` (Close Door) MUST remain allowed so local door secrets can always be wiped!
        let close_act = press(&mut state, KeyCode::Char('c'), now);
        assert!(
            matches!(close_act, KeyAction::CloseDoor { .. }),
            "c must remain allowed on status={status}, got {close_act:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// 9. Open Door Full-Width Borderless Band, Config Modal, & Non-Owner Doors
// ---------------------------------------------------------------------------

#[test]
fn open_door_live_band_is_borderless_at_x0_and_never_mentions_join() {
    let theme = Theme::amber();
    let now = Instant::now();
    let mut state = sample_populated_state();
    state.active_door = Some(sample_door_view(Vec::new()));
    state.open_modal_at(
        ModalState::OpenDoorLive {
            pen_slug: "homepen".to_owned(),
        },
        now,
    );

    // 1. At 120x36 (>= 94 cols): single unbroken row starting strictly at x = 0 with zero side borders!
    let (term120, out120) = render_with_output_to_terminal(120, 36, &state, &theme);
    assert_eq!(out120.modal_rect.unwrap().x, 0);
    assert_eq!(out120.modal_rect.unwrap().width, 120);
    let rows120 = buffer_rows(&term120);
    let key_row_120 = rows120
        .iter()
        .find(|r| r.starts_with(SAMPLE_DOOR_KEY_94))
        .expect("94-char hgd1. key must start at column x=0 on a single unbroken row at 120 cols");
    for side_border in ['│', '┃', '║'] {
        assert!(
            !key_row_120.contains(side_border),
            "key row must have ZERO side borders: {key_row_120:?}"
        );
    }
    let text120 = buffer_text(&term120);
    assert!(text120.contains("hogman knock") && text120.contains("hogman knock --stdin"));
    assert!(!text120.contains("hogman join"));
    assert!(text120.contains("Width >= 94 cols"));

    // 2. At 80x24 (< 94 cols): wraps cleanly across ceil(94 / 80) = 2 rows starting at x = 0,
    //    zero side borders, and shows width warning!
    let (term80, out80) = render_with_output_to_terminal(80, 24, &state, &theme);
    assert_eq!(out80.modal_rect.unwrap().x, 0);
    assert_eq!(out80.modal_rect.unwrap().width, 80);
    let rows80 = buffer_rows(&term80);
    let first_part = &SAMPLE_DOOR_KEY_94[..80];
    let second_part = &SAMPLE_DOOR_KEY_94[80..];
    let idx = rows80
        .iter()
        .position(|r| r == first_part)
        .expect("first 80 chars of hgd1. key must fill x=0..80 cleanly");
    assert!(
        rows80[idx + 1].starts_with(second_part),
        "remaining 14 chars must start at x=0 on next row: {:?}",
        rows80[idx + 1]
    );
    for side_border in ['│', '┃', '║'] {
        assert!(!rows80[idx].contains(side_border));
        assert!(!rows80[idx + 1].contains(side_border));
    }
    let text80 = buffer_text(&term80);
    assert!(text80.contains("Terminal < 94 cols"));
}

#[test]
fn open_door_config_uses_streaming_default_for_owner_and_single_use_for_non_owner() {
    use hogman_dag::pobox::POBOX_DEFAULT_MAX_DROPS;

    let now = Instant::now();
    let theme = Theme::amber();

    // 1. Owner opens JoinPen config (default 1h, no max_drops picker; emits POBOX_DEFAULT_MAX_DROPS = 100).
    let mut owner_state = sample_multi_pen_state();
    let _ = press(&mut owner_state, KeyCode::Char('o'), now);
    assert!(matches!(
        owner_state.modal,
        Some(ModalState::OpenDoorConfig {
            door_kind: DoorKind::JoinPen,
            ttl_preset: DoorTtlPreset::OneHour,
            ..
        })
    ));
    let modal_text = buffer_text(&render_to_terminal(100, 30, &owner_state, &theme));
    assert!(modal_text.contains("streams knocks until closed"));
    assert!(modal_text.contains("Press c anytime to close door & wipe all pending knocks."));
    assert!(!modal_text.contains("Max drops:"));

    let _ = press(&mut owner_state, KeyCode::Right, now);
    // `+`/`-` are ignored since the max_drops picker was removed.
    let _ = press(&mut owner_state, KeyCode::Char('-'), now);
    let _ = press(&mut owner_state, KeyCode::Char('+'), now);
    assert_eq!(
        press(&mut owner_state, KeyCode::Enter, now),
        KeyAction::OpenDoor {
            pen_slug: "pen-a".to_owned(),
            ttl_secs: 86_400,
            max_drops: POBOX_DEFAULT_MAX_DROPS,
            own_device: false,
        }
    );

    // 2. Non-owner opens AddOwnDevice config (single-use; emits max_drops = 1).
    let mut mem_state = sample_multi_pen_state();
    mem_state.select_pen("pen-b");
    let _ = press(&mut mem_state, KeyCode::Char('o'), now);
    assert!(matches!(
        mem_state.modal,
        Some(ModalState::OpenDoorConfig {
            door_kind: DoorKind::AddOwnDevice,
            ..
        })
    ));
    let mem_modal_text = buffer_text(&render_to_terminal(100, 30, &mem_state, &theme));
    assert!(mem_modal_text.contains("single-use"));
    let _ = press(&mut mem_state, KeyCode::Char('+'), now);
    assert_eq!(
        press(&mut mem_state, KeyCode::Enter, now),
        KeyAction::OpenDoor {
            pen_slug: "pen-b".to_owned(),
            ttl_secs: 3_600,
            max_drops: 1,
            own_device: true,
        }
    );

    // 3. Existing shell-opened door emits AttachDoor on `o` and on `Enter` in [4] Doors & Requests.
    let mut existing = sample_multi_pen_state();
    let persisted_hex = "ab".repeat(16);
    let persisted_exp = crate::ops::unix_now_secs() + 1800;
    existing.snapshot.open_doors_by_pen.insert(
        "pen-a".to_owned(),
        PersistedDoorBanner {
            door_id_hex: persisted_hex.clone(),
            expires_at_unix: persisted_exp,
        },
    );
    existing.sync_all_panel_selections();
    assert_eq!(
        press(&mut existing, KeyCode::Char('o'), now),
        KeyAction::AttachDoor {
            pen_slug: "pen-a".to_owned(),
            door_id_hex: persisted_hex.clone(),
            expires_at_unix: persisted_exp,
        }
    );
    assert!(existing.modal.is_none());

    existing.focus = FocusPanel::DoorsRequests;
    assert_eq!(
        press(&mut existing, KeyCode::Enter, now),
        KeyAction::AttachDoor {
            pen_slug: "pen-a".to_owned(),
            door_id_hex: persisted_hex.clone(),
            expires_at_unix: persisted_exp,
        }
    );

    // 3a. Successful attach opens OpenDoorLive with the reconstructed key, never logs `hgd1.`,
    //     and `[y]` copies the key cleanly.
    let mut attached_view = sample_door_view(Vec::new());
    attached_view.pen_slug = "pen-a".to_owned();
    attached_view.window_id_hex = persisted_hex.clone();
    let attach_out = apply_bg_task_result(
        &mut existing,
        BgTaskResult::DoorAttached {
            pen_slug: "pen-a".to_owned(),
            door_id_hex: persisted_hex.clone(),
            expires_at_unix: persisted_exp,
            result: Ok(AttachDoorOutcome::Attached(attached_view)),
        },
        now,
    );
    assert!(attach_out.trigger_snapshot);
    assert!(matches!(
        existing.modal,
        Some(ModalState::OpenDoorLive { ref pen_slug }) if pen_slug == "pen-a"
    ));
    assert!(existing.log_lines.iter().all(|l| !l.text.contains("hgd1.")));
    assert_eq!(
        press(&mut existing, KeyCode::Char('y'), now),
        KeyAction::CopyToClipboard {
            payload: SAMPLE_DOOR_KEY_94.to_owned(),
            label: "hgd1. door key (clear clipboard after use; SAS still protects join)".to_owned(),
        }
    );

    // 3b. RemoteClosedOrExpired clears stale persisted banner and opens OpenDoorConfig immediately.
    let mut stale_remote = sample_multi_pen_state();
    stale_remote.snapshot.open_doors_by_pen.insert(
        "pen-a".to_owned(),
        PersistedDoorBanner {
            door_id_hex: persisted_hex.clone(),
            expires_at_unix: persisted_exp,
        },
    );
    let stale_out = apply_bg_task_result(
        &mut stale_remote,
        BgTaskResult::DoorAttached {
            pen_slug: "pen-a".to_owned(),
            door_id_hex: persisted_hex.clone(),
            expires_at_unix: persisted_exp,
            result: Ok(AttachDoorOutcome::RemoteClosedOrExpired),
        },
        now,
    );
    assert!(stale_out.trigger_snapshot);
    assert!(
        !stale_remote
            .snapshot
            .open_doors_by_pen
            .contains_key("pen-a")
    );
    assert!(matches!(
        stale_remote.modal,
        Some(ModalState::OpenDoorConfig { ref pen_slug, .. }) if pen_slug == "pen-a"
    ));

    // 3c. MissingLocalSecret falls back to OpenDoorAlreadyExists where `c` closes & reopens.
    let mut missing = sample_multi_pen_state();
    missing.snapshot.open_doors_by_pen.insert(
        "pen-a".to_owned(),
        PersistedDoorBanner {
            door_id_hex: persisted_hex.clone(),
            expires_at_unix: persisted_exp,
        },
    );
    let _ = apply_bg_task_result(
        &mut missing,
        BgTaskResult::DoorAttached {
            pen_slug: "pen-a".to_owned(),
            door_id_hex: persisted_hex.clone(),
            expires_at_unix: persisted_exp,
            result: Ok(AttachDoorOutcome::MissingLocalSecret),
        },
        now,
    );
    assert!(matches!(
        missing.modal,
        Some(ModalState::OpenDoorAlreadyExists { .. })
    ));
    let missing_text = buffer_text(&render_to_terminal(100, 30, &missing, &theme));
    assert!(missing_text.contains("local door key secret is unavailable"));
    assert_eq!(
        press(&mut missing, KeyCode::Char('c'), now),
        KeyAction::CloseDoor {
            pen_slug: Some("pen-a".to_owned()),
            door_id: Some(persisted_hex),
            reopen_after: true,
        }
    );
}

// ---------------------------------------------------------------------------
// 10. Live Door Knock Queuing Without Clobbering Modals & Stale Pruning
// ---------------------------------------------------------------------------

#[test]
fn incoming_live_knock_queues_without_clobbering_open_modal_and_prunes_stale() {
    let t0 = Instant::now();
    let mut state = sample_populated_state();
    state.open_modal_at(
        ModalState::KickDevice {
            pen_slug: "homepen".to_owned(),
            handle: "carol".to_owned(),
            device_name: "carol-phone".to_owned(),
            device_pubkey_hex: "dd".repeat(32),
            fingerprint: "DDDD-DDDD-DDDD-DDDD".to_owned(),
            is_host: false,
            is_owner_handle: false,
            require_exact_kick: false,
            input: ModalInput::new("y"),
            error: None,
        },
        t0,
    );

    // Incoming knock arrives while KickDevice is open -> MUST NOT clobber KickDevice!
    let mut door = QueueDoorController::default();
    door.events
        .push_back(DoorEvent::Updated(sample_door_view(vec![sample_knock(
            "aa", "957-115", false,
        )])));
    drain_door_events_at(&mut state, &mut door, t0 + Duration::from_millis(10));

    assert!(matches!(state.modal, Some(ModalState::KickDevice { .. })));
    assert_eq!(state.queued_door_knocks.len(), 1);
    assert_eq!(state.pending_count_for_pen("homepen"), 1);
    assert!(state.toast.is_some());

    // Empty Updated clears queued knock WITHOUT touching KickDevice!
    door.events
        .push_back(DoorEvent::Updated(sample_door_view(Vec::new())));
    drain_door_events_at(&mut state, &mut door, t0 + Duration::from_millis(20));
    assert!(matches!(state.modal, Some(ModalState::KickDevice { .. })));
    assert!(state.queued_door_knocks.is_empty());

    // Conversely, an active live ApproveKnock whose knock vanished remotely DOES close cleanly!
    state.open_modal_at(
        ModalState::ApproveKnock {
            pen_slug: "homepen".to_owned(),
            door_id_hex: "01".repeat(16),
            knock_id: "aa".to_owned(),
            door_kind: DoorKind::JoinPen,
            handle: "dave".to_owned(),
            device_name: "tablet".to_owned(),
            fingerprint: "1122-3344-5566-7788".to_owned(),
            wants_host: false,
            client_only: false,
            sas_code: "957-115".to_owned(),
            is_owner_handle_collision: false,
            pending_restore_member_id: None,
            from_live_door: true,
            input: ModalInput::default(),
            error: None,
        },
        t0,
    );
    door.events
        .push_back(DoorEvent::Updated(sample_door_view(Vec::new())));
    drain_door_events_at(&mut state, &mut door, t0 + Duration::from_millis(30));
    assert!(state.modal.is_none());
    assert!(
        state
            .log_lines
            .iter()
            .any(|l| l.text.contains("approved or removed elsewhere"))
    );
}

// ---------------------------------------------------------------------------
// 11. Messages Metadata-Only Rendering, Compose Modal, & NewShare Modal
// ---------------------------------------------------------------------------

#[test]
fn messages_tab_renders_shouts_dms_and_metadata_only_secrets_and_agents() {
    let theme = Theme::amber();
    let now = Instant::now();
    let mut state = sample_populated_state();
    let pen = &mut state.snapshot.dashboard.pens[0];
    pen.inbox_messages = vec![
        AdminInboxMessageView {
            kind_label: "pinned_shout".to_owned(),
            sender_handle: "alice".to_owned(),
            sender_pubkey_hex: "aa".repeat(32),
            msg_id_hex: "01".repeat(16),
            sent_at_unix: 1_700_000_100,
            shout_seq: Some(4),
            body_text: "Maintenance window at 22:00 UTC".to_owned(),
            pinned: true,
        },
        AdminInboxMessageView {
            kind_label: "direct_text".to_owned(),
            sender_handle: "bob".to_owned(),
            sender_pubkey_hex: "bb".repeat(32),
            msg_id_hex: "02".repeat(16),
            sent_at_unix: 1_700_000_200,
            shout_seq: None,
            body_text: "NAS backup finished".to_owned(),
            pinned: false,
        },
    ];
    pen.sealed_secrets = vec![AdminSealedSecretView {
        msg_id_hex: "deadbeef".repeat(4),
        sender_handle: "bob".to_owned(),
        sender_pubkey_hex: "bb".repeat(32),
        sent_at_unix: None,
        expires_at_unix: crate::ops::unix_now_secs() + 3 * 86_400,
        size_bytes: Some(2048),
    }];
    pen.agent_results = vec![AdminAgentResultView {
        msg_id_hex: "cafebabe".repeat(4),
        sender_handle: "carol".to_owned(),
        sender_pubkey_hex: "dd".repeat(32),
        sent_at_unix: 1_700_000_300,
        size_bytes: 512,
    }];
    state.set_right_tab(RightTab::Messages);

    // By default (`show_agent_results == false`), AgentResult rows are hidden from Messages.
    let rendered_default = buffer_text(&render_to_terminal(120, 36, &state, &theme));
    assert!(rendered_default.contains("[PIN #4] @alice: Maintenance window at 22:00 UTC"));
    assert!(rendered_default.contains("DM <-   @bob: NAS backup finished"));
    assert!(rendered_default.contains("[SECRET deadbeef]"));
    assert!(rendered_default.contains("hogman inbox read-secret"));
    assert!(!rendered_default.contains("[AGENT cafebabe]"));

    // Opting into `show_agent_results == true` surfaces metadata-only AgentResult rows.
    state.config.show_agent_results = true;
    let rendered = buffer_text(&render_to_terminal(120, 36, &state, &theme));
    assert!(rendered.contains("[AGENT cafebabe]"));
    assert!(rendered.contains("never rendered raw"));

    // Compose modal: `m` from [2] Members pre-fills selected `@handle`; Ctrl-T toggles DM/Shout;
    // Ctrl-P toggles `--pin` ONLY for owners!
    state.focus = FocusPanel::Members;
    let _ = press(&mut state, KeyCode::Char('j'), now); // @bob (collapsed member row)
    let _ = press(&mut state, KeyCode::Char('m'), now);
    assert!(matches!(
        state.modal,
        Some(ModalState::ComposeMessage {
            mode: ComposeMode::Direct,
            ref recipient,
            ..
        }) if recipient.text == "bob"
    ));
    let _ = handle_key_event_at(
        &mut state,
        KeyCode::Char('t'),
        KeyModifiers::CONTROL,
        KeyEventKind::Press,
        now,
    );
    let _ = handle_key_event_at(
        &mut state,
        KeyCode::Char('p'),
        KeyModifiers::CONTROL,
        KeyEventKind::Press,
        now,
    );
    type_str(&mut state, "Pinned update", now);
    assert_eq!(
        press(&mut state, KeyCode::Enter, now),
        KeyAction::SendShout {
            pen_slug: "homepen".to_owned(),
            body: "Pinned update".to_owned(),
            pinned: true,
        }
    );

    // Non-owner cannot toggle `--pin` via Ctrl-P.
    let mut mem_state = sample_multi_pen_state();
    mem_state.select_pen("pen-b");
    let _ = press(&mut mem_state, KeyCode::Char('s'), now);
    let _ = handle_key_event_at(
        &mut mem_state,
        KeyCode::Char('p'),
        KeyModifiers::CONTROL,
        KeyEventKind::Press,
        now,
    );
    type_str(&mut mem_state, "Hello pen", now);
    assert_eq!(
        press(&mut mem_state, KeyCode::Enter, now),
        KeyAction::SendShout {
            pen_slug: "pen-b".to_owned(),
            body: "Hello pen".to_owned(),
            pinned: false,
        }
    );
}

#[test]
fn new_share_modal_gates_on_local_is_host_and_previews_double_hyphen_fqdn() {
    let now = Instant::now();
    let theme = Theme::amber();

    // Non-host blocked from opening NewShare.
    let mut non_host = sample_populated_state();
    non_host.snapshot.dashboard.pens[0].local_is_host = false;
    let _ = press(&mut non_host, KeyCode::Char('n'), now);
    assert!(non_host.modal.is_none());
    assert!(
        non_host
            .log_lines
            .iter()
            .any(|l| l.text.contains("not an active host server"))
    );

    // Local host opens 3-field NewShare modal with live `https://<slug>--<pen>.<apex>` preview.
    let mut host = sample_populated_state();
    let _ = press(&mut host, KeyCode::Char('n'), now);
    assert!(matches!(
        host.modal,
        Some(ModalState::NewShare {
            active_field: NewShareField::Slug,
            ..
        })
    ));
    type_str(&mut host, "docs", now);
    let modal_text = buffer_text(&render_to_terminal(120, 36, &host, &theme));
    assert!(
        modal_text.contains("https://docs--homepen.p.example.net"),
        "expected live double-hyphen FQDN preview:\n{modal_text}"
    );
    let _ = press(&mut host, KeyCode::Tab, now);
    type_str(&mut host, "http://127.0.0.1:9000", now);
    let _ = press(&mut host, KeyCode::Tab, now);
    type_str(&mut host, "Team Docs", now);
    assert_eq!(
        press(&mut host, KeyCode::Enter, now),
        KeyAction::PublishShare {
            pen_slug: "homepen".to_owned(),
            slug: "docs".to_owned(),
            target: "http://127.0.0.1:9000".to_owned(),
            display_name: Some("Team Docs".to_owned()),
        }
    );

    // Remote share removal is blocked (`!hosted_by_this_device`).
    host.focus = FocusPanel::Shares;
    let _ = press(&mut host, KeyCode::Char('j'), now); // `wiki` hosted on remote `nas-box`
    let _ = press(&mut host, KeyCode::Char('x'), now);
    assert!(host.modal.is_none());
    assert!(
        host.toast
            .as_ref()
            .is_some_and(|(_, m, _)| m.contains("hosted on nas-box"))
    );
}

// ---------------------------------------------------------------------------
// 12. Tracing Sink, Panic Guard (`N1`), In-Flight Commit (`N4`), & Non-Blocking Spinner
// ---------------------------------------------------------------------------

#[test]
fn tracing_sink_routes_lines_while_active_without_touching_stderr() {
    use std::io::Write;
    use tokio::sync::mpsc;
    use tracing_subscriber::fmt::MakeWriter;

    use super::tracing_sink::{
        SINK_TEST_LOCK, TuiAwareMakeWriter, activate_tui_tracing_sink, deactivate_tui_tracing_sink,
        is_tui_active,
    };

    let _guard = SINK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (tx, mut rx) = mpsc::channel(256);
    activate_tui_tracing_sink(tx);
    assert!(is_tui_active());
    {
        let mut w = TuiAwareMakeWriter.make_writer();
        writeln!(w, "WARN test event").expect("write to buffer");
    }
    deactivate_tui_tracing_sink();
    assert!(!is_tui_active());
    assert_eq!(rx.try_recv().expect("captured"), "WARN test event");
}

#[test]
fn n1_panic_flag_and_n4_in_flight_commit_and_non_blocking_busy_controls() {
    assert!(check_tui_panicked(false).is_ok());
    assert!(check_tui_panicked(true).is_err());
    assert_eq!(
        format_in_flight_interrupt_warning("approve"),
        "Interrupted during approve; run `hogman sync` to reconcile local state."
    );

    let now = Instant::now();
    let mut state = sample_populated_state();
    state.busy_status = Some(("Syncing 'homepen'...".to_owned(), 0));
    state.in_flight_commit = Some("kick");
    state.advance_spinner();
    assert_eq!(state.busy_status.as_ref().unwrap().1, 1);

    let rendered = buffer_text(&render_to_terminal(100, 24, &state, &Theme::amber()));
    assert!(rendered.contains("[/] Syncing 'homepen'..."));

    // While busy: scrolling and tab switching still work; overlapping mutations are blocked!
    let _ = press(&mut state, KeyCode::Char(']'), now);
    assert_eq!(state.right_tab, RightTab::Messages);
    assert_eq!(press(&mut state, KeyCode::Char('o'), now), KeyAction::None);
    assert!(state.modal.is_none());
    assert!(
        state
            .toast
            .as_ref()
            .is_some_and(|(_, m, _)| m.contains("Operation in progress"))
    );

    // Ctrl-C always quits immediately even while busy!
    assert_eq!(
        handle_key_event_at(
            &mut state,
            KeyCode::Char('c'),
            KeyModifiers::CONTROL,
            KeyEventKind::Press,
            now
        ),
        KeyAction::Quit
    );
    assert!(state.should_quit);
}

// ---------------------------------------------------------------------------
// 13. Single-Pass `load_tui_snapshot`, Corrupt `client_state.json`, & Warnings
// ---------------------------------------------------------------------------

#[tokio::test]
async fn broken_client_state_surfaces_error_banner_never_misleading_no_pen() {
    let rnd: [u8; 8] = hogman_dag::crypto::random_bytes().expect("rng");
    let state_dir = std::env::temp_dir().join(format!("hm-tui-broken-state-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&state_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let state_file = state_dir.join("client_state.json");
    std::fs::write(&state_file, b"{ not valid json").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&state_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let cfg = crate::config::HogmanConfig::default();
    let snap = load_tui_snapshot(&state_dir, false, &cfg).await;
    assert!(
        snap.state_error
            .as_deref()
            .is_some_and(|e| e.contains("corrupt client_state.json")),
        "expected corrupt client_state.json error, got: {:?}",
        snap.state_error
    );

    let mut state = TuiState::new(None, snap.clone());
    state.record_snapshot_diagnostics(None, &[]);
    assert!(
        state
            .log_lines
            .iter()
            .any(|l| l.level == LogLevel::Error && l.text.contains("corrupt client_state.json"))
    );

    // Identical refresh does not spam duplicate error lines.
    let before = state.log_lines.len();
    state.apply_snapshot(snap);
    assert_eq!(state.log_lines.len(), before);

    // Rendering shows STATE ERROR and NEVER misleading `(no pen)`.
    let text = buffer_text(&render_to_terminal(120, 28, &state, &Theme::amber()));
    assert!(text.contains("STATE ERROR"), "missing STATE ERROR:\n{text}");
    assert!(text.contains("corrupt client_state.json"));
    assert!(text.contains("hogman doctor --reset-state"));
    assert!(!text.contains("(no pen)"));

    // Small terminal with error banner never panics.
    let _ = render_to_terminal(30, 8, &state, &Theme::amber());

    // Recovery logs clean transition.
    state.apply_snapshot(TuiSnapshot::default());
    assert!(
        state
            .log_lines
            .iter()
            .any(|l| l.level == LogLevel::Ok && l.text.contains("Local state loaded cleanly"))
    );

    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn warnings_banner_renders_and_sanitizes_ansi_escapes() {
    let mut state = sample_populated_state();
    state.snapshot.snapshot_warnings = vec![
        "pen 'homepen': \x1b[31mfailed loading authority log\x1b[0m".to_owned(),
        "second warning".to_owned(),
    ];
    let text = buffer_text(&render_to_terminal(120, 26, &state, &Theme::amber()));
    assert!(!text.contains('\x1b'));
    assert!(
        text.contains("Diagnostics Warning")
            && text.contains("failed loading authority log")
            && text.contains("+1 more"),
        "expected sanitized warning banner:\n{text}"
    );
}

// ---------------------------------------------------------------------------
// 14. End-to-End Mock-Registry Integration Tests (Owner, Non-Owner, Messages)
// ---------------------------------------------------------------------------

struct PoboxTuiFixture {
    _owner_dir: std::path::PathBuf,
    state_dir: std::path::PathBuf,
    _member_dir: std::path::PathBuf,
    member_state_dir: std::path::PathBuf,
    sk_member: hogman_dag::Ed25519SecretKey,
    owner_kp: hogman_dag::HybridKemKeyPair,
    sk_recovery: hogman_dag::Ed25519SecretKey,
    pk_recovery: hogman_dag::Ed25519PublicKey,
    ek_recovery: hogman_dag::HybridKemPublicKey,
    group_id: hogman_dag::GroupId,
    registry_url: url::Url,
    mock: std::sync::Arc<std::sync::Mutex<hogman_test_support::pobox_door_mock::MockState>>,
    _server: tokio::task::JoinHandle<()>,
}

impl Drop for PoboxTuiFixture {
    fn drop(&mut self) {
        self._server.abort();
        let _ = std::fs::remove_dir_all(&self._owner_dir);
        let _ = std::fs::remove_dir_all(&self._member_dir);
    }
}

async fn setup_pobox_tui_fixture(tag: &str) -> PoboxTuiFixture {
    use hogman_dag::{
        AddDeviceOp, AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519SecretKey, EntryHash,
        GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair, LogOp, MemberProfile,
        PROTOCOL_VERSION, SigAlg, SignedDirectorySnapshot, UnsignedLogEntry, WrapAlg,
        compute_key_commit, compute_owner_ek_hash, derive_pen_transport_key, encrypt_directory,
        sign_device_pop, sign_genesis_freshness_attestation, sign_pen_slug_binding, wrap_gmk,
    };

    use hogman_test_support::pobox_door_mock::{MockState, spawn_mock_registry};
    use crate::ops::{
        load_or_init_master_seed, store_device_hybrid_kem, store_owner_kem_keypair,
        store_owner_secret_key, store_pen_gmk, unix_now_secs,
    };
    use crate::state::{ClientStore, open_device_keychains, PenClientRecord};

    let rnd: [u8; 8] = hogman_dag::crypto::random_bytes().expect("rng");
    let owner_dir = std::env::temp_dir().join(format!("hm-vt100-owner-{tag}-{}", hex::encode(rnd)));
    let member_dir =
        std::env::temp_dir().join(format!("hm-vt100-member-{tag}-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&owner_dir).unwrap();
    std::fs::create_dir_all(&member_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&owner_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&member_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let mut owner_store = ClientStore::open(owner_dir.clone()).unwrap();
    let owner_kc = open_device_keychains(&owner_dir).unwrap();
    let mut member_store = ClientStore::open(member_dir.clone()).unwrap();
    let member_kc = open_device_keychains(&member_dir).unwrap();

    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let owner_kp = HybridKemKeyPair::generate().unwrap();
    let owner_ek = owner_kp.public_key().unwrap();
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
    let gmk = Gmk::generate().unwrap();

    let owner_master_seed = load_or_init_master_seed(&owner_kc).unwrap();
    let sk_owner_dev = derive_pen_transport_key(&owner_master_seed, &group_id);
    let owner_dev_kem = HybridKemKeyPair::generate().unwrap();
    let owner_dev_ek = owner_dev_kem.public_key().unwrap();
    let owner_dev_pop = sign_device_pop(&sk_owner_dev, &group_id, &owner_dev_ek).unwrap();
    let owner_wrap = wrap_gmk(
        &gmk,
        &owner_dev_ek,
        &group_id,
        1,
        1,
        &sk_owner_dev.public_key(),
    )
    .unwrap();
    let rec_wrap = wrap_gmk(
        &gmk,
        &rec_bundle.ek_recovery,
        &group_id,
        1,
        1,
        &rec_bundle.pk_recovery,
    )
    .unwrap();

    let mut dir_snap = DirectorySnapshot {
        pen_name: "farm".to_owned(),
        pen_slug: "farm".to_owned(),
        owner_ek: Some(owner_ek),
        allowed_relay_urls: vec!["https://relay.example".to_owned()],
        pen_slug_binding: Some(sign_pen_slug_binding(&sk_owner, group_id, 1, "farm").unwrap()),
        ..Default::default()
    };
    dir_snap.members.insert(
        sk_owner_dev.public_key(),
        MemberProfile {
            handle: "owner".to_owned(),
            device_name: "owner-box".to_owned(),
            member_id: None,
        },
    );
    let enc_dir =
        encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir_snap).unwrap();

    let genesis_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(owner_wrap.wrap_alg),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: sk_owner.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rec_bundle.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rec_bundle.ek_recovery.clone(),
            enc_dk_recovery: rec_bundle.enc_dk_recovery,
            initial_device_pubkey: sk_owner_dev.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: owner_dev_ek,
            initial_device_pop: owner_dev_pop,
            initial_device_is_host: false,
            initial_device_wrap: owner_wrap,
            recovery_wrap: rec_wrap,
            key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
            directory: enc_dir,
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: sign_genesis_freshness_attestation(
                &rec_bundle.sk_recovery,
                group_id,
                unix_now_secs() - 60,
            )
            .unwrap(),
            owner_ek_hash: Some(owner_ek_hash),
        })),
    }
    .sign(&sk_owner)
    .unwrap();

    let mut auth_state = AuthorityState::from_genesis(genesis_entry.clone()).unwrap();

    // Enroll non-owner member (`alice` / `alice-laptop`) using her real master seed.
    let member_master_seed = load_or_init_master_seed(&member_kc).unwrap();
    let sk_member = derive_pen_transport_key(&member_master_seed, &group_id);
    let member_kem = HybridKemKeyPair::generate().unwrap();
    let member_ek = member_kem.public_key().unwrap();
    let member_pop = sign_device_pop(&sk_member, &group_id, &member_ek).unwrap();
    let member_wrap = wrap_gmk(&gmk, &member_ek, &group_id, 1, 1, &sk_member.public_key()).unwrap();
    let add_member = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: auth_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(member_wrap.wrap_alg),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: sk_member.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: member_ek,
            device_pop: member_pop,
            is_host: false,
            device_wrap: member_wrap,
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    auth_state.apply_entry(add_member.clone(), None).unwrap();
    dir_snap.members.insert(
        sk_member.public_key(),
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "alice-laptop".to_owned(),
            member_id: None,
        },
    );

    let signed_dir =
        SignedDirectorySnapshot::sign(&sk_owner, group_id, 1, 1, 1, &gmk, &dir_snap).unwrap();
    let mock = std::sync::Arc::new(std::sync::Mutex::new(MockState {
        entries: vec![(1, genesis_entry), (2, add_member)],
        directory_cbor: Some(signed_dir.to_canonical_cbor().unwrap()),
        ..Default::default()
    }));
    let (registry_url, server) = spawn_mock_registry(std::sync::Arc::clone(&mock)).await;

    let make_rec = |dev_pk: Ed25519PublicKey| {
        let mut rec = PenClientRecord::new_active(
            group_id,
            auth_state.genesis_hash(),
            "farm".to_owned(),
            "p.example.net".to_owned(),
            dev_pk,
            sk_owner.public_key(),
            rec_bundle.pk_recovery,
            1,
            1,
            1,
            auth_state.head_seq(),
            auth_state.head_hash(),
            registry_url.clone(),
            vec![url::Url::parse("https://relay.example").unwrap()],
            Some(dir_snap.clone()),
        );
        rec.owner_signed_relay_urls = vec![url::Url::parse("https://relay.example").unwrap()];
        rec.directory_seq = 1;
        rec.record_verified_authority_head(&auth_state);
        rec
    };

    owner_store
        .upsert_pen(make_rec(sk_owner_dev.public_key()))
        .unwrap();
    owner_store.save_pen_authority_log(&auth_state).unwrap();
    store_owner_secret_key(&owner_kc, group_id, &sk_owner).unwrap();
    store_owner_kem_keypair(&owner_kc, group_id, &owner_kp).unwrap();
    store_pen_gmk(&owner_kc, group_id, &gmk).unwrap();
    store_device_hybrid_kem(&owner_kc, group_id, &owner_dev_kem).unwrap();

    member_store
        .upsert_pen(make_rec(sk_member.public_key()))
        .unwrap();
    member_store.save_pen_authority_log(&auth_state).unwrap();
    store_pen_gmk(&member_kc, group_id, &gmk).unwrap();
    store_device_hybrid_kem(&member_kc, group_id, &member_kem).unwrap();

    PoboxTuiFixture {
        _owner_dir: owner_dir.clone(),
        state_dir: owner_dir,
        _member_dir: member_dir.clone(),
        member_state_dir: member_dir,
        sk_member,
        owner_kp,
        sk_recovery: rec_bundle.sk_recovery,
        pk_recovery: rec_bundle.pk_recovery,
        ek_recovery: rec_bundle.ek_recovery,
        group_id,
        registry_url,
        mock,
        _server: server,
    }
}

async fn submit_test_join_knock(
    registry_url: &url::Url,
    door_key: &str,
    handle: &str,
    device_name: &str,
    wants_host: bool,
) -> crate::ops::pobox_door::SubmittedKnock {
    let rnd: [u8; 8] = hogman_dag::crypto::random_bytes().expect("rng");
    let dir = std::env::temp_dir().join(format!("hm-vt100-joiner-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&dir).unwrap();
    let mut store = crate::state::ClientStore::open(dir.clone()).unwrap();
    let kc = crate::state::InMemoryKeychain::new();
    let client = crate::registry_client::RegistryClient::new(registry_url.clone(), true).unwrap();
    let knocked = crate::ops::pobox_door::submit_pobox_knock(
        &mut store,
        &kc,
        &client,
        door_key,
        handle,
        device_name,
        wants_host,
        true,
    )
    .await
    .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    knocked
}

#[tokio::test]
async fn vt100_pobox_owner_open_approve_escalations_and_close_e2e() {
    use super::pobox_door::{PoboxDoorController, parse_door_id_hex};

    let fx = setup_pobox_tui_fixture("owner-e2e").await;
    let ctx = CommandContext {
        state_dir: fx.state_dir.clone(),
        using_default_state_dir: false,
        allow_insecure_http: true,
        config: crate::config::HogmanConfig::default(),
        owner_unlock_cache: std::sync::Arc::new(crate::state::OwnerUnlockCache::new()),
    };
    let snap = load_tui_snapshot(&fx.state_dir, false, &ctx.config).await;
    let mut state = TuiState::new(Some("farm".to_owned()), snap);
    let mut door = PoboxDoorController::new(fx.state_dir.clone(), true)
        .with_poll_interval(Duration::from_millis(25));

    // 1. Open a multi-drop JoinPen door (max 10).
    let active_door = door.open("farm", 600, 10, false).await.unwrap();
    assert!(active_door.door_code.starts_with("hgd1."));
    assert_eq!(active_door.door_kind, DoorKind::JoinPen);
    let door_id = parse_door_id_hex(&active_door.window_id_hex).unwrap();
    state.active_door = Some(active_door.clone());

    // 2. Submit personal (`dave`), server (`bob`), and owner-handle collision (`owner`) knocks.
    let dave = submit_test_join_knock(
        &fx.registry_url,
        &active_door.door_code,
        "dave",
        "dave-laptop",
        false,
    )
    .await;
    let bob = submit_test_join_knock(
        &fx.registry_url,
        &active_door.door_code,
        "bob",
        "bob-srv",
        true,
    )
    .await;
    let owner_col = submit_test_join_knock(
        &fx.registry_url,
        &active_door.door_code,
        "owner",
        "owner-tablet",
        true,
    )
    .await;

    // 3. Passive `execute_refresh_approvals(..., false)` discovers all 3 drops cleanly.
    let rep = execute_refresh_approvals(ctx.clone(), "farm".to_owned(), false).await;
    apply_action_report(&mut state, rep, Instant::now());
    let pending = state.pending_requests_for_pen("farm");
    assert_eq!(pending.len(), 3);

    let find_join_knock_id = |target_handle: &str| -> String {
        pending
            .iter()
            .find_map(|item| match item {
                PendingRequestItem::JoinDrop {
                    handle, knock_id, ..
                } if handle == target_handle => Some(knock_id.clone()),
                _ => None,
            })
            .expect("expected JoinDrop for handle")
    };
    let dave_knock_id = find_join_knock_id("dave");
    let bob_knock_id = find_join_knock_id("bob");
    let owner_col_knock_id = find_join_knock_id("owner");
    assert_ne!(dave_knock_id, dave.device_pubkey.to_hex());
    assert_ne!(bob_knock_id, bob.device_pubkey.to_hex());
    assert_ne!(owner_col_knock_id, owner_col.device_pubkey.to_hex());

    // 4. Approve personal (`dave`) via typed executor (immediately clears pending row on Ok!).
    let dave_rep = execute_commit_join_approval(
        ctx.clone(),
        "farm".to_owned(),
        active_door.window_id_hex.clone(),
        dave_knock_id.clone(),
        false,
        false,
        None,
    )
    .await;
    assert_eq!(
        dave_rep.resolved_request,
        Some((
            "farm".to_owned(),
            Some(active_door.window_id_hex.clone()),
            dave_knock_id,
        ))
    );
    assert_eq!(dave_rep.refresh_approvals_pen.as_deref(), Some("farm"));
    let dave_out = apply_action_report(&mut state, dave_rep, Instant::now());
    assert!(dave_out.bump_approvals_epoch);
    assert_eq!(state.pending_requests_for_pen("farm").len(), 2);
    assert_eq!(fx.mock.lock().unwrap().entries.len(), 3);

    // 5. Approve desktop host (`bob`) directly -> AddDevice(is_host=true) + IssueCertGrant.
    let bob_rep = execute_commit_join_approval(
        ctx.clone(),
        "farm".to_owned(),
        active_door.window_id_hex.clone(),
        bob_knock_id,
        false,
        false,
        None,
    )
    .await;
    apply_action_report(&mut state, bob_rep, Instant::now());
    assert_eq!(fx.mock.lock().unwrap().entries.len(), 5);
    assert!(matches!(
        &fx.mock.lock().unwrap().entries[4].1.body.op,
        hogman_dag::LogOp::IssueCertGrant(_)
    ));

    // 6. Approve owner-handle collision (`owner`) with `confirm_owner_handle = true` -> host forced OFF!
    let col_rep = execute_commit_join_approval(
        ctx.clone(),
        "farm".to_owned(),
        active_door.window_id_hex.clone(),
        owner_col_knock_id,
        false,
        true,
        None,
    )
    .await;
    apply_action_report(&mut state, col_rep, Instant::now());
    assert_eq!(fx.mock.lock().unwrap().entries.len(), 6);
    assert!(matches!(
        &fx.mock.lock().unwrap().entries[5].1.body.op,
        hogman_dag::LogOp::AddDevice(op) if !op.is_host
    ));

    // 7. `execute_kick_device` refuses kicking the active owner device cleanly!
    let owner_pk_hex = state
        .active_pen_view()
        .unwrap()
        .members
        .iter()
        .find(|m| m.is_this_device)
        .expect("local owner device")
        .device_pubkey_hex
        .clone();
    let self_kick_rep = execute_kick_device(
        ctx.clone(),
        "farm".to_owned(),
        owner_pk_hex,
        "@owner / owner-box".to_owned(),
    )
    .await;
    assert!(
        self_kick_rep
            .logs
            .iter()
            .any(|(_, m)| m.contains("Cannot kick this active owner device"))
    );

    // 8. Close door wipes local door secret and closes remotely.
    let msg = door.close(Some("farm"), None).await.unwrap();
    assert!(msg.contains("Closed door"));
    let kc = crate::state::open_device_keychains(&fx.state_dir).unwrap();
    assert!(
        crate::state::load_door_secret(&kc, &door_id)
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn vt100_pobox_non_owner_add_own_device_and_owner_device_add_e2e() {
    use super::pobox_door::{PoboxDoorController, parse_door_id_hex};

    let fx = setup_pobox_tui_fixture("non-owner-e2e").await;
    let member_ctx = CommandContext {
        state_dir: fx.member_state_dir.clone(),
        using_default_state_dir: false,
        allow_insecure_http: true,
        config: crate::config::HogmanConfig::default(),
        owner_unlock_cache: std::sync::Arc::new(crate::state::OwnerUnlockCache::new()),
    };
    let owner_ctx = CommandContext {
        state_dir: fx.state_dir.clone(),
        using_default_state_dir: false,
        allow_insecure_http: true,
        config: crate::config::HogmanConfig::default(),
        owner_unlock_cache: std::sync::Arc::new(crate::state::OwnerUnlockCache::new()),
    };

    // 1. Non-owner (`alice`) fails closed on bare `own_device = false` and on `max_drops > 1`,
    //    and opens `AddOwnDevice` with `own_device = true` and `max_drops = 1`.
    let mut mem_door = PoboxDoorController::new(fx.member_state_dir.clone(), true)
        .with_poll_interval(Duration::from_millis(25));
    assert!(mem_door.open("farm", 3600, 1, false).await.is_err());
    assert!(mem_door.open("farm", 3600, 10, true).await.is_err());
    let opened = mem_door.open("farm", 3600, 1, true).await.unwrap();
    assert_eq!(opened.door_kind, DoorKind::AddOwnDevice);
    assert_eq!(opened.max_knocks, 1);
    let door_id = parse_door_id_hex(&opened.window_id_hex).unwrap();

    // 2. Alice's new phone knocks on her AddOwnDevice door (with a spoofed handle that MUST be ignored!).
    let phone = submit_test_join_knock(
        &fx.registry_url,
        &opened.door_code,
        "spoofed-handle",
        "alice-phone",
        false,
    )
    .await;

    // 3. Passive inspection surfaces `PendingRequestItem::AddOwnDrop`.
    let mem_inspect = execute_refresh_approvals(member_ctx.clone(), "farm".to_owned(), false).await;
    let (_, mem_approvals) = mem_inspect.updated_approvals.expect("approvals");
    let phone_knock_id = match mem_approvals.items.as_slice() {
        [
            PendingRequestItem::AddOwnDrop {
                knock_id,
                device_name,
                ..
            },
        ] if device_name == "alice-phone" => knock_id.clone(),
        other => panic!("expected AddOwnDrop for alice-phone, got {other:?}"),
    };
    assert_ne!(phone_knock_id, phone.device_pubkey.to_hex());

    // 4. Alice forwards SAS-verified AddOwnDevice to pen owner -> closes door & sends owner envelope!
    let fwd_rep = execute_commit_add_own_forward(
        member_ctx,
        "farm".to_owned(),
        opened.window_id_hex.clone(),
        phone_knock_id,
        false,
    )
    .await;
    assert!(fwd_rep.close_live_door_id.is_some());
    let mem_kc = crate::state::open_device_keychains(&fx.member_state_dir).unwrap();
    assert!(
        crate::state::load_door_secret(&mem_kc, &door_id)
            .unwrap()
            .is_none()
    );

    // 5. Owner passively inspects pending approvals -> sees `OwnerDeviceAdd` with authoritative handle `alice`!
    let owner_inspect =
        execute_refresh_approvals(owner_ctx.clone(), "farm".to_owned(), false).await;
    let (_, owner_approvals) = owner_inspect.updated_approvals.expect("owner approvals");
    let msg_id_hex = match owner_approvals.items.as_slice() {
        [
            PendingRequestItem::OwnerDeviceAdd {
                msg_id_hex,
                authoritative_handle,
                new_device_name,
                ..
            },
        ] => {
            assert_eq!(authoritative_handle, "alice");
            assert_eq!(new_device_name, "alice-phone");
            msg_id_hex.clone()
        }
        other => panic!("expected OwnerDeviceAdd, got {other:?}"),
    };

    // 6. Owner approves `OwnerDeviceAdd` -> commits Layer-0 AddDevice(is_host=true) + 90d CertGrant & acks owner envelope!
    let appr_rep =
        execute_commit_owner_device_add(owner_ctx, "farm".to_owned(), msg_id_hex, false).await;
    assert!(
        appr_rep
            .logs
            .iter()
            .any(|(lvl, m)| *lvl == LogLevel::Ok && m.contains("alice-phone"))
    );
    assert_eq!(fx.mock.lock().unwrap().entries.len(), 4);
    assert!(matches!(
        &fx.mock.lock().unwrap().entries[2].1.body.op,
        hogman_dag::LogOp::AddDevice(op) if op.is_host
    ));
    assert!(matches!(
        &fx.mock.lock().unwrap().entries[3].1.body.op,
        hogman_dag::LogOp::IssueCertGrant(_)
    ));
    assert_eq!(fx.mock.lock().unwrap().acked_owner_ids.len(), 1);
}

#[tokio::test]
async fn vt100_pobox_live_controller_resolve_knock_auto_closes_single_drop_door() {
    use super::pobox_door::{PoboxDoorController, parse_door_id_hex};

    let fx = setup_pobox_tui_fixture("live-single").await;
    let mut door = PoboxDoorController::new(fx.state_dir.clone(), true)
        .with_poll_interval(Duration::from_millis(25));
    let active = door.open("farm", 3600, 1, false).await.unwrap();
    let door_id = parse_door_id_hex(&active.window_id_hex).unwrap();

    let erin = submit_test_join_knock(
        &fx.registry_url,
        &active.door_code,
        "erin",
        "erin-pad",
        false,
    )
    .await;

    let mut state = TuiState::new(
        Some("farm".to_owned()),
        load_tui_snapshot(
            &fx.state_dir,
            false,
            &crate::config::HogmanConfig::default(),
        )
        .await,
    );
    state.active_door = Some(active.clone());

    let mut arrived = false;
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        drain_door_events_at(&mut state, &mut door, Instant::now());
        if !state.queued_door_knocks.is_empty() {
            arrived = true;
            break;
        }
    }
    assert!(arrived, "expected live poller to deliver erin's knock");
    let erin_knock_id = state.queued_door_knocks[0].knock_id.clone();
    assert_ne!(erin_knock_id, erin.device_pubkey.to_hex());

    fx.mock.lock().unwrap().event_log.clear();
    let res = door
        .resolve_knock(DoorKnockDecision::Approve {
            door_id_hex: active.window_id_hex.clone(),
            knock_id: erin_knock_id,
            client_only: false,
            confirm_owner_handle: false,
            confirm_restore_handle: None,
        })
        .await
        .unwrap();
    assert!(matches!(
        res,
        DoorKnockResolution::ApprovedJoin {
            door_closed: true,
            ..
        }
    ));
    {
        let st = fx.mock.lock().unwrap();
        assert_eq!(st.entries.len(), 3);
        assert_eq!(st.close_calls, vec![active.window_id_hex.clone()]);
        assert!(
            !st.event_log.contains(&"ack_door_drops"),
            "single-use live approval must close directly without /drops/ack: {:?}",
            st.event_log
        );
    }
    let kc = crate::state::open_device_keychains(&fx.state_dir).unwrap();
    assert!(
        crate::state::load_door_secret(&kc, &door_id)
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn i152_single_use_door_close_is_terminal_under_aggressive_1ms_poller() {
    // Regression test for I-152: with an aggressive 1ms poller cadence repeated across multiple
    // single-use doors, `resolve_knock` MUST serialize against the poller and make `close_door`
    // strictly terminal so no trailing `ack_door_drops` ever fires after `close_door`.
    let fx = setup_pobox_tui_fixture("i152-aggressive").await;
    let mut door = super::PoboxDoorController::new(fx.state_dir.clone(), true)
        .with_poll_interval(Duration::from_millis(1));

    for round in 0..8 {
        let handle = format!("peer{round}");
        let dev = format!("pad-{round}");
        let active = door.open("farm", 3600, 1, false).await.unwrap();
        let _knocked =
            submit_test_join_knock(&fx.registry_url, &active.door_code, &handle, &dev, false).await;

        let mut state = TuiState::new(
            Some("farm".to_owned()),
            load_tui_snapshot(
                &fx.state_dir,
                false,
                &crate::config::HogmanConfig::default(),
            )
            .await,
        );
        state.active_door = Some(active.clone());

        let mut arrived = false;
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(5)).await;
            drain_door_events_at(&mut state, &mut door, Instant::now());
            if !state.queued_door_knocks.is_empty() {
                arrived = true;
                break;
            }
        }
        assert!(
            arrived,
            "round {round}: expected live poller to deliver knock"
        );
        let knock_id = state.queued_door_knocks[0].knock_id.clone();

        // Let the 1ms poller spin several ticks before resolving to maximize race pressure.
        tokio::time::sleep(Duration::from_millis(10)).await;
        fx.mock.lock().unwrap().event_log.clear();

        let res = door
            .resolve_knock(DoorKnockDecision::Approve {
                door_id_hex: active.window_id_hex.clone(),
                knock_id,
                client_only: false,
                confirm_owner_handle: false,
                confirm_restore_handle: None,
            })
            .await
            .unwrap();
        assert!(matches!(
            res,
            DoorKnockResolution::ApprovedJoin {
                door_closed: true,
                ..
            }
        ));

        // Yield briefly after resolution to confirm no lingering poller task fires a trailing ack.
        tokio::time::sleep(Duration::from_millis(20)).await;
        let st = fx.mock.lock().unwrap();
        assert!(
            !st.event_log.contains(&"ack_door_drops"),
            "round {round}: I-152 regression — trailing ack_door_drops after close_door: {:?}",
            st.event_log
        );
        assert!(
            st.event_log.contains(&"close_door"),
            "round {round}: expected close_door in event_log: {:?}",
            st.event_log
        );
    }
}

#[tokio::test]
async fn vt100_pobox_dm_and_shout_executors_surface_results_and_sync_inbox() {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::{Path as AxumPath, Query};
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::routing::{get, post};
    use ciborium::Value;
    use hogman_dag::cbor::{
        CborMapBuilder, CborMapReader, cbor_bytes, cbor_u64, decode_canonical_value_int_keys,
        encode_canonical_value_int_keys, expect_array, expect_bytes, expect_fixed_bytes,
    };
    use hogman_dag::pobox::{DirectEnvelope, POBOX_ID_LEN};
    use hogman_dag::{CanonicalCbor, EntryHash};
    use tokio::net::TcpListener;

    let fx = setup_pobox_tui_fixture("msg-shout").await;

    type DirectQueueEntry = ([u8; POBOX_ID_LEN], Vec<u8>);

    #[derive(Default)]
    struct MsgMock {
        shouts: Vec<(u64, Vec<u8>)>,
        direct_queues: HashMap<String, Vec<DirectQueueEntry>>,
        reject_next_direct: bool,
    }
    #[derive(serde::Deserialize)]
    struct ShoutsQuery {
        after_seq: Option<u64>,
    }

    let msg_mock = Arc::new(Mutex::new(MsgMock::default()));
    let base_mock = Arc::clone(&fx.mock);
    let cbor_resp = |status: StatusCode, body: Vec<u8>| {
        (
            status,
            [(axum::http::header::CONTENT_TYPE, "application/cbor")],
            body,
        )
            .into_response()
    };

    let app = Router::new()
        .route(
            "/v2/pens/{gid}/entries",
            get({
                let st = Arc::clone(&base_mock);
                move |AxumPath(gid): AxumPath<String>| {
                    let st = Arc::clone(&st);
                    async move {
                        let guard = st.lock().unwrap();
                        let mut head_seq = 0u64;
                        let mut head_hash = EntryHash::ZERO;
                        let mut entries_json = Vec::new();
                        for (seq, entry) in &guard.entries {
                            let hash = entry.verify_signatures_strict().unwrap();
                            head_seq = *seq;
                            head_hash = hash;
                            entries_json.push(serde_json::json!({
                                "seq": seq,
                                "owner_epoch": entry.body.owner_epoch,
                                "entry_hash": hash.to_hex(),
                                "is_spine": entry.body.op.is_spine_op(),
                                "entry_cbor_hex": hex::encode(entry.to_canonical_cbor().unwrap()),
                            }));
                        }
                        axum::Json(serde_json::json!({
                            "group_id": gid,
                            "head_seq": head_seq,
                            "head_hash": head_hash.to_hex(),
                            "owner_epoch": 1,
                            "recovery_epoch": 1,
                            "gmk_epoch": 1,
                            "frozen": false,
                            "pinned_relay_url": "https://relay.example",
                            "allowed_relay_urls": ["https://relay.example"],
                            "has_more": false,
                            "entries": entries_json,
                        }))
                        .into_response()
                    }
                }
            }),
        )
        .route(
            "/v2/pens/{gid}/directory",
            get({
                let st = Arc::clone(&base_mock);
                move || {
                    let st = Arc::clone(&st);
                    async move {
                        match st.lock().unwrap().directory_cbor.clone() {
                            Some(cbor) => cbor_resp(StatusCode::OK, cbor),
                            None => StatusCode::NOT_FOUND.into_response(),
                        }
                    }
                }
            }),
        )
        .route(
            "/v2/pens/{gid}/pobox/shouts",
            post({
                let st = Arc::clone(&msg_mock);
                move |AxumPath(_gid): AxumPath<String>, body: Bytes| {
                    let st = Arc::clone(&st);
                    async move {
                        let mut guard = st.lock().unwrap();
                        let seq = (guard.shouts.len() as u64) + 1;
                        guard.shouts.push((seq, body.to_vec()));
                        let mut map = CborMapBuilder::new();
                        map.insert(1, cbor_u64(seq));
                        cbor_resp(
                            StatusCode::CREATED,
                            encode_canonical_value_int_keys(&map.build()).unwrap(),
                        )
                    }
                }
            })
            .get({
                let st = Arc::clone(&msg_mock);
                move |AxumPath(_gid): AxumPath<String>, Query(q): Query<ShoutsQuery>| {
                    let st = Arc::clone(&st);
                    async move {
                        let after = q.after_seq.unwrap_or(0);
                        let guard = st.lock().unwrap();
                        let rows: Vec<Value> = guard
                            .shouts
                            .iter()
                            .filter(|(seq, _)| *seq > after)
                            .map(|(seq, raw)| {
                                Value::Array(vec![cbor_u64(*seq), Value::Bytes(raw.clone())])
                            })
                            .collect();
                        let mut map = CborMapBuilder::new();
                        map.insert(1, Value::Array(rows));
                        cbor_resp(
                            StatusCode::OK,
                            encode_canonical_value_int_keys(&map.build()).unwrap(),
                        )
                    }
                }
            }),
        )
        .route(
            "/v2/pens/{gid}/pobox/direct",
            post({
                let st = Arc::clone(&msg_mock);
                move |AxumPath(_gid): AxumPath<String>, body: Bytes| {
                    let st = Arc::clone(&st);
                    async move {
                        let val = decode_canonical_value_int_keys(&body).unwrap();
                        let mut r = CborMapReader::new(&val).unwrap();
                        let arr = expect_array(r.take_required(1).unwrap()).unwrap();
                        r.finish().unwrap();
                        let mut guard = st.lock().unwrap();
                        let mut accepted = Vec::new();
                        let mut rejected = Vec::new();
                        for item in arr {
                            let raw = expect_bytes(item).unwrap().to_vec();
                            let env = DirectEnvelope::from_canonical_cbor(&raw).unwrap();
                            if guard.reject_next_direct {
                                guard.reject_next_direct = false;
                                let mut rej = CborMapBuilder::new();
                                rej.insert(1, cbor_bytes(env.recipient_device_pubkey.as_bytes()))
                                    .insert(2, cbor_bytes(env.msg_id.as_slice()))
                                    .insert(3, Value::Text("mailbox full".to_owned()));
                                rejected.push(rej.build());
                            } else {
                                guard
                                    .direct_queues
                                    .entry(env.recipient_device_pubkey.to_hex())
                                    .or_default()
                                    .push((env.msg_id, raw));
                                accepted.push(cbor_bytes(env.msg_id.as_slice()));
                            }
                        }
                        let mut resp_map = CborMapBuilder::new();
                        resp_map
                            .insert(1, Value::Array(accepted))
                            .insert(2, Value::Array(rejected));
                        cbor_resp(
                            StatusCode::OK,
                            encode_canonical_value_int_keys(&resp_map.build()).unwrap(),
                        )
                    }
                }
            })
            .get({
                let st = Arc::clone(&msg_mock);
                move |AxumPath(_gid): AxumPath<String>, headers: axum::http::HeaderMap| {
                    let st = Arc::clone(&st);
                    async move {
                        let pk_hex = headers
                            .get(crate::registry_client::HEADER_PUBKEY)
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .to_owned();
                        let guard = st.lock().unwrap();
                        let items: Vec<Value> = guard
                            .direct_queues
                            .get(&pk_hex)
                            .map(|q| q.iter().map(|(_, raw)| Value::Bytes(raw.clone())).collect())
                            .unwrap_or_default();
                        let mut map = CborMapBuilder::new();
                        map.insert(1, Value::Array(items));
                        cbor_resp(
                            StatusCode::OK,
                            encode_canonical_value_int_keys(&map.build()).unwrap(),
                        )
                    }
                }
            }),
        )
        .route(
            "/v2/pens/{gid}/pobox/direct/ack",
            post({
                let st = Arc::clone(&msg_mock);
                move |AxumPath(_gid): AxumPath<String>,
                      headers: axum::http::HeaderMap,
                      body: Bytes| {
                    let st = Arc::clone(&st);
                    async move {
                        let pk_hex = headers
                            .get(crate::registry_client::HEADER_PUBKEY)
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .to_owned();
                        let val = decode_canonical_value_int_keys(&body).unwrap();
                        let mut r = CborMapReader::new(&val).unwrap();
                        let arr = expect_array(r.take_required(1).unwrap()).unwrap();
                        r.finish().unwrap();
                        let ids: Vec<[u8; POBOX_ID_LEN]> = arr
                            .iter()
                            .map(|item| expect_fixed_bytes::<POBOX_ID_LEN>(item).unwrap())
                            .collect();
                        let mut guard = st.lock().unwrap();
                        let mut acked = 0u64;
                        if let Some(q) = guard.direct_queues.get_mut(&pk_hex) {
                            let before = q.len();
                            q.retain(|(id, _)| !ids.contains(id));
                            acked = (before - q.len()) as u64;
                        }
                        let mut map = CborMapBuilder::new();
                        map.insert(1, cbor_u64(acked));
                        cbor_resp(
                            StatusCode::OK,
                            encode_canonical_value_int_keys(&map.build()).unwrap(),
                        )
                    }
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let msg_url = url::Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let msg_server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Point both owner and member ClientStore records at our messaging-capable mock server.
    for dir in [&fx.state_dir, &fx.member_state_dir] {
        let mut store = crate::state::ClientStore::open(dir.clone()).unwrap();
        let mut rec = store.get_pen(&fx.group_id).unwrap().clone();
        rec.registry_url = msg_url.clone();
        store.upsert_pen(rec).unwrap();
    }

    let owner_ctx = CommandContext {
        state_dir: fx.state_dir.clone(),
        using_default_state_dir: false,
        allow_insecure_http: true,
        config: crate::config::HogmanConfig::default(),
        owner_unlock_cache: std::sync::Arc::new(crate::state::OwnerUnlockCache::new()),
    };
    let member_ctx = CommandContext {
        state_dir: fx.member_state_dir.clone(),
        using_default_state_dir: false,
        allow_insecure_http: true,
        config: crate::config::HogmanConfig::default(),
        owner_unlock_cache: std::sync::Arc::new(crate::state::OwnerUnlockCache::new()),
    };

    // 1. Owner posts pinned shout -> succeeds and syncs straight into local `inbox.json`.
    let shout_rep = execute_send_shout(
        owner_ctx.clone(),
        "farm".to_owned(),
        "Welcome to the farm!".to_owned(),
        true,
    )
    .await;
    assert!(
        shout_rep
            .logs
            .iter()
            .any(|(lvl, m)| *lvl == LogLevel::Ok && m.contains("pinned shout")),
        "expected pinned shout Ok log: {:?}",
        shout_rep.logs
    );

    let snap_after_shout = load_tui_snapshot(&fx.state_dir, false, &owner_ctx.config).await;
    let msgs = &snap_after_shout.dashboard.pens[0].inbox_messages;
    assert!(
        msgs.iter()
            .any(|m| m.pinned && m.body_text == "Welcome to the farm!"),
        "single-pass snapshot must read pinned shout from local inbox.json: {msgs:?}"
    );

    // 2. Non-owner attempting pinned shout fails closed!
    let bad_pin = execute_send_shout(
        member_ctx.clone(),
        "farm".to_owned(),
        "Unauthorized pin".to_owned(),
        true,
    )
    .await;
    assert!(
        bad_pin
            .logs
            .iter()
            .any(|(lvl, m)| *lvl == LogLevel::Error && m.contains("owner signing key"))
    );

    // 3. Owner sends DM to `@alice` -> surfaces accepted count cleanly, and member inbox sync reads it!
    let dm_rep = execute_send_dm(
        owner_ctx.clone(),
        "farm".to_owned(),
        "@alice".to_owned(),
        "Direct hello!".to_owned(),
    )
    .await;
    assert!(
        dm_rep
            .logs
            .iter()
            .any(|(lvl, m)| *lvl == LogLevel::Ok && m.contains("1/1 device(s) accepted")),
        "expected DM accepted count: {:?}",
        dm_rep.logs
    );
    assert!(dm_rep.refresh_snapshot);
    let owner_snap_after_dm = load_tui_snapshot(&fx.state_dir, false, &owner_ctx.config).await;
    assert!(
        owner_snap_after_dm
            .sent_dms_by_pen
            .get("farm")
            .is_some_and(|list| list
                .iter()
                .any(|e| e.recipient == "alice" && e.body_text == "Direct hello!")),
        "owner snapshot should include persisted local sent DM echo: {:?}",
        owner_snap_after_dm.sent_dms_by_pen
    );
    let _ = super::commands::execute_sync_inbox(member_ctx.clone(), "farm".to_owned()).await;
    let member_snap = load_tui_snapshot(&fx.member_state_dir, false, &member_ctx.config).await;
    assert!(
        member_snap.dashboard.pens[0]
            .inbox_messages
            .iter()
            .any(|m| m.body_text == "Direct hello!" && m.sender_handle == "owner"),
        "member snapshot should include synced DM: {:?}",
        member_snap.dashboard.pens[0].inbox_messages
    );

    // 4. Partial/rejected DM delivery surfaces explicit Warn + rejected device reason!
    msg_mock.lock().unwrap().reject_next_direct = true;
    let rej_rep = execute_send_dm(
        owner_ctx,
        "farm".to_owned(),
        "@alice".to_owned(),
        "Will be rejected".to_owned(),
    )
    .await;
    assert!(
        rej_rep
            .logs
            .iter()
            .any(|(lvl, m)| *lvl == LogLevel::Warn && m.contains("mailbox full")),
        "expected rejected DM reason surfaced in logs: {:?}",
        rej_rep.logs
    );
    assert!(rej_rep.focus_activity_tab);

    msg_server.abort();
    let _ = (&fx.sk_member, &fx.owner_kp, fx.group_id);
}

// ---------------------------------------------------------------------------
// 15. Red-Team Audit P1 & P2 Regression Tests
// ---------------------------------------------------------------------------

#[test]
fn p1_1_approvals_remove_resolved_on_ok_keep_on_err_and_discard_stale_epoch() {
    let now = Instant::now();
    let mut state = sample_populated_state();
    let door_hex = "01".repeat(16);
    let knock = sample_knock("k-live", "123-456", false);
    state.active_door = Some(sample_door_view(vec![knock.clone()]));
    state.queued_door_knocks.push_back(knock);
    state.apply_pen_pending_approvals(
        "homepen".to_owned(),
        PenPendingApprovals {
            items: vec![
                PendingRequestItem::JoinDrop {
                    door_id_hex: "02".repeat(16),
                    knock_id: "k-nonlive".to_owned(),
                    handle: "eve".to_owned(),
                    device_name: "eve-box".to_owned(),
                    fingerprint: "EEEE-1111-2222-3333".to_owned(),
                    wants_host: false,
                    sas_code: "222-333".to_owned(),
                    is_owner_handle_collision: false,
                    pending_restore_member_id: None,
                    from_live_door: false,
                },
                PendingRequestItem::OwnerDeviceAdd {
                    msg_id_hex: "03".repeat(16),
                    authoritative_handle: "bob".to_owned(),
                    requester_device_name: "nas-box".to_owned(),
                    new_device_name: "bob-phone".to_owned(),
                    fingerprint: "BBBB-4444-5555-6666".to_owned(),
                },
            ],
            invalid_owner_requests: 0,
            last_checked_unix: 100,
            vault_locked: false,
        },
    );
    assert_eq!(state.pending_requests_for_pen("homepen").len(), 3);

    // 1. LiveKnockResolved(Err) MUST keep the live knock visible and retryable!
    let err_out = apply_bg_task_result(
        &mut state,
        BgTaskResult::LiveKnockResolved {
            pen_slug: "homepen".to_owned(),
            door_id_hex: door_hex.clone(),
            knock_id: "k-live".to_owned(),
            result: Err(anyhow::anyhow!("transient network timeout")),
        },
        now,
    );
    assert!(err_out.trigger_snapshot);
    assert!(!err_out.bump_approvals_epoch);
    assert_eq!(state.queued_door_knocks.len(), 1);
    assert_eq!(state.pending_requests_for_pen("homepen").len(), 3);

    // 2. Non-live ActionReport with `resolved_request` immediately removes row and bumps epoch.
    let act_out = apply_action_report(
        &mut state,
        ActionReport {
            logs: vec![(LogLevel::Ok, "Approved @eve".to_owned())],
            refresh_snapshot: true,
            resolved_request: Some((
                "homepen".to_owned(),
                Some("02".repeat(16)),
                "k-nonlive".to_owned(),
            )),
            refresh_approvals_pen: Some("homepen".to_owned()),
            ..ActionReport::default()
        },
        now,
    );
    assert_eq!(
        act_out,
        BgApplyOutcome {
            trigger_snapshot: true,
            bump_approvals_epoch: true,
            refresh_approvals_pen: Some("homepen".to_owned()),
        }
    );
    assert_eq!(state.pending_requests_for_pen("homepen").len(), 2);

    // 3. LiveKnockResolved(Ok(ApprovedJoin)) removes live knock and bumps epoch.
    let ok_out = apply_bg_task_result(
        &mut state,
        BgTaskResult::LiveKnockResolved {
            pen_slug: "homepen".to_owned(),
            door_id_hex: door_hex,
            knock_id: "k-live".to_owned(),
            result: Ok(DoorKnockResolution::ApprovedJoin {
                pen_slug: "homepen".to_owned(),
                handle: "dave".to_owned(),
                device_name: "tablet".to_owned(),
                is_host: false,
                entry_seq: 13,
                door_closed: false,
            }),
        },
        now,
    );
    assert!(ok_out.bump_approvals_epoch);
    assert_eq!(ok_out.refresh_approvals_pen.as_deref(), Some("homepen"));
    assert!(state.queued_door_knocks.is_empty());
    assert_eq!(state.pending_requests_for_pen("homepen").len(), 1);

    // 4. Stale PassiveApprovalsResult (epoch < current_epoch) MUST be discarded (no resurrection!).
    let stale_applied = apply_passive_approvals_result(
        &mut state,
        PassiveApprovalsResult {
            epoch: 0,
            pen_slug: "homepen".to_owned(),
            approvals: Some(PenPendingApprovals {
                items: vec![PendingRequestItem::JoinDrop {
                    door_id_hex: "02".repeat(16),
                    knock_id: "k-nonlive".to_owned(),
                    handle: "eve".to_owned(),
                    device_name: "eve-box".to_owned(),
                    fingerprint: "EEEE-1111-2222-3333".to_owned(),
                    wants_host: false,
                    sas_code: "222-333".to_owned(),
                    is_owner_handle_collision: false,
                    pending_restore_member_id: None,
                    from_live_door: false,
                }],
                invalid_owner_requests: 0,
                last_checked_unix: 100,
                vault_locked: false,
            }),
            logs: Vec::new(),
        },
        2,
    );
    assert!(!stale_applied, "stale approvals refresh must be discarded");
    assert_eq!(state.pending_requests_for_pen("homepen").len(), 1);

    // 5. Current-epoch PassiveApprovalsResult IS applied cleanly.
    let fresh_applied = apply_passive_approvals_result(
        &mut state,
        PassiveApprovalsResult {
            epoch: 2,
            pen_slug: "homepen".to_owned(),
            approvals: Some(PenPendingApprovals::default()),
            logs: Vec::new(),
        },
        2,
    );
    assert!(fresh_applied);
    assert!(state.pending_requests_for_pen("homepen").is_empty());
}

#[test]
fn p1_2_right_pane_word_wrap_exact_osc8_row_and_bottom_lines_visible_at_80x24() {
    use ratatui::text::Line;

    let theme = Theme::amber();
    let mut state = sample_populated_state();
    state.focus = FocusPanel::Shares;

    // Craft a warning & display_name that word-wrap into strictly MORE visual rows than div_ceil
    // predicts at 80x24 (right pane inner_width = 51): 99 display cols => div_ceil(99, 51) == 2,
    // but word-wrapping produces 3 visual rows!
    let long_warn = "verylongwordthatcannotfitonrow1 anotherlongwordthatcannotfitonrow2";
    let full_warn = format!("Diagnostics Warning: {long_warn} — press [D]");
    let full_warn_cols = ratatui::text::Span::raw(full_warn.as_str()).width();
    assert!(
        wrap_line_to_width(Line::from(full_warn.clone()), 51).len() > full_warn_cols.div_ceil(51),
        "test fixture must trigger word-wrap row count > div_ceil"
    );
    state.snapshot.snapshot_warnings = vec![long_warn.to_owned()];
    state.snapshot.dashboard.pens[0].shares[0].display_name =
        "gallery superlongsharetitlethatwrapsontoanewrow".to_owned();

    let (term, out) = render_with_output_to_terminal(80, 24, &state, &theme);
    assert_eq!(out.links.len(), 1, "expected 1 OSC 8 link for Web share");
    let link = &out.links[0];
    let rows = buffer_rows(&term);
    let target_row = &rows[usize::from(link.y)];
    let col_slice: String = target_row.chars().skip(usize::from(link.x)).collect();
    assert!(
        col_slice.starts_with(&link.url),
        "OSC 8 link row {} col {} must start with {:?}, got row {:?}",
        link.y,
        link.x,
        link.url,
        target_row
    );
    assert!(!target_row.contains("HTTPS URL"));
    assert!(!target_row.contains("Kind:"));

    // Activity tab at bottom scroll: newest line MUST be 100% visible even when older lines
    // word-wrap into extra rows beyond div_ceil!
    state.set_right_tab(RightTab::Activity);
    for i in 0..25 {
        state.push_log(
            LogLevel::Info,
            format!(
                "entry-{i:02} alpha verylongunbrokenwordforcingwrap{i:02} and anotherlongtoken{i:02}"
            ),
        );
    }
    state.push_log(LogLevel::Ok, "SENTINEL_NEWEST_ACTIVITY_999");
    let (act_term, _) = render_with_output_to_terminal(80, 24, &state, &theme);
    let act_text = buffer_text(&act_term);
    assert!(
        act_text.contains("SENTINEL_NEWEST_ACTIVITY_999"),
        "newest Activity line was clipped at bottom scroll:\n{act_text}"
    );

    // Messages tab at bottom scroll: newest message + footer MUST be 100% visible!
    state.set_right_tab(RightTab::Messages);
    let pen = &mut state.snapshot.dashboard.pens[0];
    for i in 0..20 {
        pen.inbox_messages.push(AdminInboxMessageView {
            kind_label: "direct_text".to_owned(),
            sender_handle: "bob".to_owned(),
            sender_pubkey_hex: "bb".repeat(32),
            msg_id_hex: format!("{i:032x}"),
            sent_at_unix: 1_700_000_000 + i,
            shout_seq: None,
            body_text: format!("msg-{i:02} superlongunbrokentokenforcingwrap{i:02} tailword{i:02}"),
            pinned: false,
        });
    }
    pen.inbox_messages.push(AdminInboxMessageView {
        kind_label: "direct_text".to_owned(),
        sender_handle: "alice".to_owned(),
        sender_pubkey_hex: "aa".repeat(32),
        msg_id_hex: "ff".repeat(16),
        sent_at_unix: 1_700_001_000,
        shout_seq: None,
        body_text: "SENTINEL_NEWEST_MSG_999".to_owned(),
        pinned: false,
    });
    let (msg_term, _) = render_with_output_to_terminal(80, 24, &state, &theme);
    let msg_text = buffer_text(&msg_term);
    assert!(
        msg_text.contains("SENTINEL_NEWEST_MSG_999")
            && msg_text.contains("Synced via hogman-daemon"),
        "newest Messages lines were clipped at bottom scroll:\n{msg_text}"
    );
}

#[test]
fn p1_3_modal_cursor_lands_on_prompt_row_after_wrapping_and_stays_in_bounds() {
    let theme = Theme::amber();
    let t0 = Instant::now();
    let t_ready = t0 + CONFIRM_ENTER_DEBOUNCE;

    let cases: Vec<(ModalState, &str)> = vec![
        (
            ModalState::ApproveEscalation {
                pen_slug: "homepen".to_owned(),
                door_id_hex: "01".repeat(16),
                knock_id: "02".repeat(16),
                handle: "dave".to_owned(),
                device_name: "production-server-node".to_owned(),
                fingerprint: "1122-3344-5566-7788".to_owned(),
                client_only: false,
                required_token: "SERVER".to_owned(),
                restore_member_id: None,
                from_live_door: true,
                input: ModalInput::new("SER"),
                error: None,
            },
            "Type exact SERVER + Enter: SER",
        ),
        (
            ModalState::ApproveEscalation {
                pen_slug: "homepen".to_owned(),
                door_id_hex: "01".repeat(16),
                knock_id: "02".repeat(16),
                handle: "alice".to_owned(),
                device_name: "secondary-tablet-device".to_owned(),
                fingerprint: "1122-3344-5566-7788".to_owned(),
                client_only: false,
                required_token: "OWNER-HANDLE".to_owned(),
                restore_member_id: None,
                from_live_door: false,
                input: ModalInput::new("OWN"),
                error: None,
            },
            "Type exact OWNER-HANDLE + Enter: OWN",
        ),
        (
            ModalState::KickDevice {
                pen_slug: "homepen".to_owned(),
                handle: "bob".to_owned(),
                device_name: "nas-box".to_owned(),
                device_pubkey_hex: "bb".repeat(32),
                fingerprint: "BBBB-BBBB-BBBB-BBBB".to_owned(),
                is_host: true,
                is_owner_handle: false,
                require_exact_kick: true,
                input: ModalInput::new("KI"),
                error: None,
            },
            "Type exact KICK + Enter: KI",
        ),
    ];

    for (modal, expected_prompt_text) in cases {
        let mut state = sample_populated_state();
        state.open_modal_at(modal, t0);

        // At 120x36: cursor MUST land on the exact visual row containing the input prompt!
        let (term120, out120) = render_with_output_to_terminal_at(120, 36, &state, &theme, t_ready);
        let pos = out120
            .cursor_pos
            .expect("expected visible cursor at 120x36");
        let rows120 = buffer_rows(&term120);
        assert!(
            rows120[usize::from(pos.y)].contains(expected_prompt_text),
            "cursor row {} did not contain {:?}; actual row: {:?}\nfull modal rows:\n{}",
            pos.y,
            expected_prompt_text,
            rows120[usize::from(pos.y)],
            rows120.join("\n")
        );

        // At tiny 30x8: cursor MUST be None (when prompt overflows inner.bottom()) or strictly in bounds!
        let (_, out30) = render_with_output_to_terminal_at(30, 8, &state, &theme, t_ready);
        if let Some(p30) = out30.cursor_pos {
            assert!(
                p30.x < 30 && p30.y < 8,
                "cursor out of bounds at 30x8: {p30:?}"
            );
        }
    }
}

#[test]
fn p1_4_open_door_live_and_reopen_target_modal_pen_not_switched_active_pen() {
    let now = Instant::now();
    let theme = Theme::amber();
    let mut state = sample_multi_pen_state();
    let door_a_hex = "aa".repeat(16);
    let door_b_hex = "bb".repeat(16);
    state.active_door = Some(ActiveDoorView {
        window_id_hex: door_a_hex.clone(),
        pen_slug: "pen-a".to_owned(),
        door_code: SAMPLE_DOOR_KEY_94.to_owned(),
        door_kind: DoorKind::JoinPen,
        role_label: "JoinPen".to_owned(),
        expires_label: "55m left".to_owned(),
        knocks_count: 0,
        max_knocks: 10,
        pending_knocks: Vec::new(),
    });
    state.snapshot.open_doors_by_pen.insert(
        "pen-b".to_owned(),
        PersistedDoorBanner {
            door_id_hex: door_b_hex,
            expires_at_unix: crate::ops::unix_now_secs() + 3600,
        },
    );

    // Operator switches active pen to `pen-b` while `OpenDoorLive { pen_slug: "pen-a" }` is open!
    state.select_pen("pen-b");
    state.open_modal_at(
        ModalState::OpenDoorLive {
            pen_slug: "pen-a".to_owned(),
        },
        now,
    );

    // `y` copies pen-a's key, and `c` strictly closes pen-a (NEVER pen-b!).
    assert_eq!(resolve_copy_payload(&state).unwrap().0, SAMPLE_DOOR_KEY_94);
    assert_eq!(
        press(&mut state, KeyCode::Char('c'), now),
        KeyAction::CloseDoor {
            pen_slug: Some("pen-a".to_owned()),
            door_id: Some(door_a_hex.clone()),
            reopen_after: false,
        }
    );

    // Mismatched `OpenDoorLive { pen_slug: "pen-b" }` when active_door is `pen-a` fails closed!
    state.open_modal_at(
        ModalState::OpenDoorLive {
            pen_slug: "pen-b".to_owned(),
        },
        now,
    );
    assert!(resolve_copy_payload(&state).is_err());
    let (term, out) = render_with_output_to_terminal(120, 36, &state, &theme);
    assert!(out.modal_rect.is_none());
    assert!(!buffer_text(&term).contains(SAMPLE_DOOR_KEY_94));
    state.close_modal();

    // `DoorClosed { pen_slug: Some("pen-a"), reopen_after: true }` opens config for `pen-a`, NOT `pen-b`!
    let _ = apply_bg_task_result(
        &mut state,
        BgTaskResult::DoorClosed {
            pen_slug: Some("pen-a".to_owned()),
            door_id: Some(door_a_hex),
            reopen_after: true,
            result: Ok("Closed door for pen 'pen-a'.".to_owned()),
        },
        now,
    );
    assert!(matches!(
        state.modal,
        Some(ModalState::OpenDoorConfig {
            ref pen_slug,
            door_kind: DoorKind::JoinPen,
            ..
        }) if pen_slug == "pen-a"
    ));
}

#[test]
fn p1_5_submit_active_modal_fails_closed_on_lifecycle_toctou_and_stale_snapshot_discarded() {
    let t0 = Instant::now();
    let t_ready = t0 + CONFIRM_ENTER_DEBOUNCE;

    // Unknown non-active status must fail closed in `check_pen_mutable`.
    let mut pen = sample_populated_state().snapshot.dashboard.pens[0].clone();
    pen.status = "suspended".to_owned();
    assert!(check_pen_mutable(&pen).is_err());

    // Open modals while pen is active, then transition pen lifecycle before Enter.
    for new_status in ["pending_delete", "frozen(seq=5)", "quarantined(revoked)"] {
        let modals = vec![
            ModalState::KickDevice {
                pen_slug: "homepen".to_owned(),
                handle: "carol".to_owned(),
                device_name: "carol-phone".to_owned(),
                device_pubkey_hex: "dd".repeat(32),
                fingerprint: "DDDD-DDDD-DDDD-DDDD".to_owned(),
                is_host: false,
                is_owner_handle: false,
                require_exact_kick: false,
                input: ModalInput::new("y"),
                error: None,
            },
            ModalState::NewShare {
                pen_slug: "homepen".to_owned(),
                pen_apex: "p.example.net".to_owned(),
                active_field: NewShareField::Slug,
                slug: ModalInput::new("docs"),
                target: ModalInput::new("http://127.0.0.1:9000"),
                display_name: ModalInput::default(),
                error: None,
            },
            ModalState::ComposeMessage {
                pen_slug: "homepen".to_owned(),
                is_owner: true,
                mode: ComposeMode::Shout,
                active_field: super::state::ComposeField::Body,
                recipient: ModalInput::default(),
                body: ModalInput::new("hello"),
                pinned: false,
                error: None,
            },
            ModalState::OpenDoorConfig {
                pen_slug: "homepen".to_owned(),
                local_is_owner: true,
                door_kind: DoorKind::JoinPen,
                ttl_preset: DoorTtlPreset::OneHour,
                error: None,
            },
        ];

        for modal in modals {
            let mut state = sample_populated_state();
            state.open_modal_at(modal, t0);
            state.snapshot.dashboard.pens[0].status = new_status.to_owned();
            let act = press(&mut state, KeyCode::Enter, t_ready);
            assert_eq!(
                act,
                KeyAction::None,
                "modal submission must fail closed when pen became {new_status}"
            );
            assert!(
                state.modal.is_none(),
                "TOCTOU-blocked modal must close cleanly for {new_status}"
            );
        }
    }

    // Stale snapshot from earlier epoch MUST be discarded (cannot resurrect closed door!).
    let mut state = sample_populated_state();
    let mut stale_snap = state.snapshot.clone();
    stale_snap.open_doors_by_pen.insert(
        "homepen".to_owned(),
        PersistedDoorBanner {
            door_id_hex: "ab".repeat(16),
            expires_at_unix: crate::ops::unix_now_secs() + 3600,
        },
    );
    assert!(!apply_snapshot_if_current(
        &mut state,
        stale_snap.clone(),
        1,
        2
    ));
    assert!(!state.snapshot.open_doors_by_pen.contains_key("homepen"));
    assert!(apply_snapshot_if_current(&mut state, stale_snap, 2, 2));
    assert!(state.snapshot.open_doors_by_pen.contains_key("homepen"));
}

#[tokio::test]
async fn p1_5_dm_and_shout_executors_reject_quarantined_pending_delete_and_frozen_pens() {
    use crate::state::{ClientStore, PenLifecycleStatus};

    let fx = setup_pobox_tui_fixture("msg-lifecycle").await;
    let ctx = CommandContext {
        state_dir: fx.state_dir.clone(),
        using_default_state_dir: false,
        allow_insecure_http: true,
        config: crate::config::HogmanConfig::default(),
        owner_unlock_cache: std::sync::Arc::new(crate::state::OwnerUnlockCache::new()),
    };

    for bad_status in [
        PenLifecycleStatus::Quarantined {
            reason: "revoked".to_owned(),
            revoked_at_seq: Some(2),
            webview_cache_purged: false,
        },
        PenLifecycleStatus::PendingDelete {
            delete_seq: 2,
            requested_at_unix: 100,
            delete_at_unix: Some(crate::ops::unix_now_secs() + 3600),
        },
        PenLifecycleStatus::Frozen { equiv_seq: 2 },
    ] {
        let mut store = ClientStore::open(fx.state_dir.clone()).unwrap();
        let mut rec = store.get_pen(&fx.group_id).unwrap().clone();
        rec.status = bad_status;
        store.upsert_pen(rec).unwrap();

        let dm = execute_send_dm(
            ctx.clone(),
            "farm".to_owned(),
            "alice".to_owned(),
            "blocked".to_owned(),
        )
        .await;
        assert!(
            dm.logs.iter().any(|(lvl, _)| *lvl == LogLevel::Error),
            "DM must fail closed on non-active pen: {:?}",
            dm.logs
        );

        let shout =
            execute_send_shout(ctx.clone(), "farm".to_owned(), "blocked".to_owned(), false).await;
        assert!(
            shout.logs.iter().any(|(lvl, _)| *lvl == LogLevel::Error),
            "Shout must fail closed on non-active pen: {:?}",
            shout.logs
        );
    }
}

#[test]
fn p1_6_forwarded_device_add_false_and_door_closed_err_clear_ghost_door() {
    let now = Instant::now();
    let mut state = sample_populated_state();
    let door_hex = "01".repeat(16);
    state.active_door = Some(sample_door_view(vec![sample_knock("k1", "111-222", false)]));
    state
        .queued_door_knocks
        .push_back(sample_knock("k1", "111-222", false));
    state.snapshot.open_doors_by_pen.insert(
        "homepen".to_owned(),
        PersistedDoorBanner {
            door_id_hex: door_hex.clone(),
            expires_at_unix: crate::ops::unix_now_secs() + 3600,
        },
    );
    state.open_modal_at(
        ModalState::OpenDoorLive {
            pen_slug: "homepen".to_owned(),
        },
        now,
    );

    // When remote close returned `door_closed: false`, the local door secret was preserved and the
    // poller kept running, so UI MUST keep active_door, open_doors_by_pen, and OpenDoorLive intact
    // and warn the user to retry closing (`CC-09b`).
    let fwd_fail_out = apply_bg_task_result(
        &mut state,
        BgTaskResult::LiveKnockResolved {
            pen_slug: "homepen".to_owned(),
            door_id_hex: door_hex.clone(),
            knock_id: "k1".to_owned(),
            result: Ok(DoorKnockResolution::ForwardedDeviceAdd {
                pen_slug: "homepen".to_owned(),
                device_name: "alice-phone".to_owned(),
                door_closed: false,
            }),
        },
        now,
    );
    assert!(fwd_fail_out.trigger_snapshot);
    assert!(
        state.active_door.is_some(),
        "door_closed == false must keep active_door live"
    );
    assert!(
        state.snapshot.open_doors_by_pen.contains_key("homepen"),
        "door_closed == false must keep persisted door banner visible"
    );
    assert!(
        state.modal.is_some(),
        "door_closed == false must keep OpenDoorLive modal open"
    );
    assert!(
        state.log_lines.iter().any(
            |l| l.level == LogLevel::Warn && l.text.contains("local door secret was preserved")
        ),
        "door_closed == false must log a warning that local door secret was preserved"
    );

    // ApprovedJoin with `door_closed: false` must also keep door state intact.
    let join_fail_out = apply_bg_task_result(
        &mut state,
        BgTaskResult::LiveKnockResolved {
            pen_slug: "homepen".to_owned(),
            door_id_hex: door_hex.clone(),
            knock_id: "k2".to_owned(),
            result: Ok(DoorKnockResolution::ApprovedJoin {
                pen_slug: "homepen".to_owned(),
                handle: "bob".to_owned(),
                device_name: "bob-laptop".to_owned(),
                is_host: false,
                entry_seq: 3,
                door_closed: false,
            }),
        },
        now,
    );
    assert!(join_fail_out.trigger_snapshot);
    assert!(state.active_door.is_some());
    assert!(state.snapshot.open_doors_by_pen.contains_key("homepen"));

    // Once `door_closed: true` arrives, UI MUST clear active_door, open_doors_by_pen, and modal.
    let fwd_ok_out = apply_bg_task_result(
        &mut state,
        BgTaskResult::LiveKnockResolved {
            pen_slug: "homepen".to_owned(),
            door_id_hex: door_hex.clone(),
            knock_id: "k3".to_owned(),
            result: Ok(DoorKnockResolution::ForwardedDeviceAdd {
                pen_slug: "homepen".to_owned(),
                device_name: "alice-tablet".to_owned(),
                door_closed: true,
            }),
        },
        now,
    );
    assert!(fwd_ok_out.trigger_snapshot);
    assert!(state.active_door.is_none());
    assert!(!state.snapshot.open_doors_by_pen.contains_key("homepen"));
    assert!(state.modal.is_none());
    assert!(
        state
            .log_lines
            .iter()
            .any(|l| l.level == LogLevel::Ok && l.text.contains("local door secret wiped")),
        "door_closed == true must report local door secret wiped"
    );

    // `DoorClosed(Err)` MUST return `trigger_snapshot = true` so wiped local secrets refresh out.
    let err_out = apply_bg_task_result(
        &mut state,
        BgTaskResult::DoorClosed {
            pen_slug: Some("homepen".to_owned()),
            door_id: Some(door_hex),
            reopen_after: false,
            result: Err(anyhow::anyhow!("remote close failed after local wipe")),
        },
        now,
    );
    assert!(err_out.trigger_snapshot);
}

#[tokio::test]
async fn p1_6_pobox_controller_poll_event_clears_active_on_remote_close() {
    use super::pobox_door::{PoboxDoorController, parse_door_id_hex};

    let fx = setup_pobox_tui_fixture("poll-closed").await;
    let mut door = PoboxDoorController::new(fx.state_dir.clone(), true)
        .with_poll_interval(Duration::from_millis(20));
    let opened = door.open("farm", 3600, 5, false).await.unwrap();
    let door_id = parse_door_id_hex(&opened.window_id_hex).unwrap();

    // Simulate external/remote close by deleting local door secret so poller emits `DoorEvent::Closed`.
    let store = crate::state::ClientStore::open(fx.state_dir.clone()).unwrap();
    let kc = crate::state::open_device_keychains(&fx.state_dir).unwrap();
    crate::state::delete_door_secret(&store, &kc, &door_id).unwrap();

    let mut saw_closed = false;
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        while let Some(ev) = door.poll_event() {
            if matches!(ev, DoorEvent::Closed(_)) {
                saw_closed = true;
            }
        }
        if saw_closed {
            break;
        }
    }
    assert!(saw_closed, "expected DoorEvent::Closed after external wipe");
    assert!(
        door.shutdown().await.is_none(),
        "shutdown() must return None after DoorEvent::Closed (never falsely claiming door remains open)"
    );
}

#[test]
fn p2_2_right_scroll_clamps_to_max_scroll_and_clears_false_paused_on_short_log() {
    let theme = Theme::amber();
    let now = Instant::now();
    let mut state = sample_populated_state();
    state.set_right_tab(RightTab::Activity);

    // Short log fits completely -> `right_max_scroll == 0`, so `Ctrl-U` must NOT trigger `[PAUSED]`.
    let (_, out_short) = render_with_output_to_terminal(80, 24, &state, &theme);
    assert_eq!(out_short.right_max_scroll, 0);
    state.record_right_max_scroll(out_short.right_max_scroll);
    let _ = handle_key_event_at(
        &mut state,
        KeyCode::Char('u'),
        KeyModifiers::CONTROL,
        KeyEventKind::Press,
        now,
    );
    assert_eq!(state.right_scroll[RightTab::Activity.index()], 0);
    assert!(!state.right_scroll_paused[RightTab::Activity.index()]);
    let (short_term, _) = render_with_output_to_terminal(80, 24, &state, &theme);
    assert!(!buffer_text(&short_term).contains("[PAUSED"));

    // Long log -> scrolling up clamps strictly to `max_scroll` so scrolling down responds immediately.
    for i in 0..50 {
        state.push_log(LogLevel::Info, format!("line {i}"));
    }
    let (_, out_long) = render_with_output_to_terminal(80, 24, &state, &theme);
    assert!(out_long.right_max_scroll > 0);
    state.record_right_max_scroll(out_long.right_max_scroll);
    for _ in 0..20 {
        state.scroll_right_up(10);
    }
    assert_eq!(
        state.right_scroll[RightTab::Activity.index()],
        out_long.right_max_scroll
    );
    assert!(state.right_scroll_paused[RightTab::Activity.index()]);
    state.scroll_right_down(10);
    assert_eq!(
        state.right_scroll[RightTab::Activity.index()],
        out_long.right_max_scroll.saturating_sub(10)
    );
}

#[test]
fn p2_3_live_modal_input_preserves_spaces_and_uses_display_width_cursor() {
    let theme = Theme::amber();
    let now = Instant::now();

    assert_eq!(
        escape_live_input_preserving_spaces("a  b \x1b\u{200b}"),
        "a  b \\u{1b}\\u{200b}"
    );

    // Trailing & consecutive spaces remain visibly rendered and cursor follows trailing space.
    let mut state = sample_populated_state();
    state.open_modal_at(
        ModalState::ComposeMessage {
            pen_slug: "homepen".to_owned(),
            is_owner: true,
            mode: ComposeMode::Shout,
            active_field: super::state::ComposeField::Body,
            recipient: ModalInput::default(),
            body: ModalInput::new("hello  "),
            pinned: false,
            error: None,
        },
        now,
    );
    let (term_sp, out_sp) = render_with_output_to_terminal(120, 36, &state, &theme);
    let pos_sp = out_sp.cursor_pos.expect("cursor pos");
    let popup_sp = out_sp.modal_rect.expect("modal rect");
    let inner_x_sp = popup_sp.x + 2;
    let buf_sp = term_sp.backend().buffer();
    let rendered_prompt: String = (inner_x_sp..inner_x_sp + 9)
        .map(|x| buf_sp.cell((x, pos_sp.y)).unwrap().symbol())
        .collect();
    assert_eq!(rendered_prompt, "> hello  ");
    assert_eq!(pos_sp.x, inner_x_sp + 9);

    // Wide CJK characters advance cursor by display column width (2 per CJK char, not 1 per char).
    let mut cjk_input = ModalInput::new("日本語a");
    cjk_input.cursor = "日本".len(); // 2 wide chars = 4 display columns
    state.open_modal_at(
        ModalState::ComposeMessage {
            pen_slug: "homepen".to_owned(),
            is_owner: true,
            mode: ComposeMode::Shout,
            active_field: super::state::ComposeField::Body,
            recipient: ModalInput::default(),
            body: cjk_input,
            pinned: false,
            error: None,
        },
        now,
    );
    let (term_cjk, out_cjk) = render_with_output_to_terminal(120, 36, &state, &theme);
    let pos_cjk = out_cjk.cursor_pos.expect("cjk cursor pos");
    let popup = out_cjk.modal_rect.expect("modal rect");
    let inner_x = popup.x + 2;
    // Prompt `"> "` is 2 cols + `"日本"` is 4 display cols => `inner_x + 6`.
    assert_eq!(pos_cjk.x, inner_x + 6);
    let buf_cjk = term_cjk.backend().buffer();
    assert_eq!(
        buf_cjk.cell((inner_x + 2, pos_cjk.y)).unwrap().symbol(),
        "日"
    );
    assert_eq!(
        buf_cjk.cell((inner_x + 4, pos_cjk.y)).unwrap().symbol(),
        "本"
    );
    assert_eq!(
        buf_cjk.cell((inner_x + 6, pos_cjk.y)).unwrap().symbol(),
        "語"
    );
    assert_eq!(
        buf_cjk.cell((inner_x + 8, pos_cjk.y)).unwrap().symbol(),
        "a"
    );
}

#[test]
fn p2_4_wide_cjk_handles_never_clip_right_aligned_badges() {
    let theme = Theme::amber();
    let mut state = sample_populated_state();
    state.snapshot.dashboard.pens[0].pen_slug = "日本語のペン名前が長いテスト".to_owned();
    state.active_pen = Some("日本語のペン名前が長いテスト".to_owned());
    state.snapshot.dashboard.pens[0].members[0].device_name = "日本語サーバー機械名長い".to_owned();
    state.snapshot.dashboard.pens[0].members[0].handle = "太郎".to_owned();
    state.active_door = Some(ActiveDoorView {
        window_id_hex: "01".repeat(16),
        pen_slug: "日本語のペン名前が長いテスト".to_owned(),
        door_code: SAMPLE_DOOR_KEY_94.to_owned(),
        door_kind: DoorKind::JoinPen,
        role_label: "JoinPen".to_owned(),
        expires_label: "58m left".to_owned(),
        knocks_count: 1,
        max_knocks: 10,
        pending_knocks: vec![sample_knock("k1", "111-222", false)],
    });
    state
        .queued_door_knocks
        .push_back(sample_knock("k1", "111-222", false));
    state.focus = FocusPanel::Members;
    state.sync_all_panel_selections();

    let term = render_to_terminal(80, 24, &state, &theme);
    let rows = buffer_rows(&term);
    assert!(
        rows[0].contains("[DOOR OPEN · 58m]") && rows[0].contains("[1 PENDING]"),
        "wide CJK pen slug clipped top-bar badges: {:?}",
        rows[0]
    );
    // Wide CJK member handle row keeps right-aligned device count `(1)` flush against border `┃`!
    assert!(
        rows.iter()
            .any(|r| r.contains("@太 郎") && r.contains("(1)┃")),
        "wide CJK member row clipped right-aligned device count:\n{}",
        rows.join("\n")
    );
}

#[test]
fn p2_5_prune_stale_live_door_knocks_closes_live_escalation_modal() {
    let t0 = Instant::now();
    let mut state = sample_populated_state();
    let mut door = QueueDoorController::default();

    // Step-2 live ApproveEscalation MUST close when its knock disappears remotely!
    state.open_modal_at(
        ModalState::ApproveEscalation {
            pen_slug: "homepen".to_owned(),
            door_id_hex: "01".repeat(16),
            knock_id: "aa".to_owned(),
            handle: "dave".to_owned(),
            device_name: "srv-box".to_owned(),
            fingerprint: "1122-3344-5566-7788".to_owned(),
            client_only: false,
            required_token: "SERVER".to_owned(),
            restore_member_id: None,
            from_live_door: true,
            input: ModalInput::new("SER"),
            error: None,
        },
        t0,
    );
    door.events
        .push_back(DoorEvent::Updated(sample_door_view(Vec::new())));
    let _ = drain_door_events_at(&mut state, &mut door, t0 + Duration::from_millis(10));
    assert!(
        state.modal.is_none(),
        "stale live ApproveEscalation must close when knock disappears"
    );

    // Non-live ApproveEscalation MUST NOT be touched by live door updates!
    state.open_modal_at(
        ModalState::ApproveEscalation {
            pen_slug: "homepen".to_owned(),
            door_id_hex: "01".repeat(16),
            knock_id: "aa".to_owned(),
            handle: "dave".to_owned(),
            device_name: "srv-box".to_owned(),
            fingerprint: "1122-3344-5566-7788".to_owned(),
            client_only: false,
            required_token: "SERVER".to_owned(),
            restore_member_id: None,
            from_live_door: false,
            input: ModalInput::new("SER"),
            error: None,
        },
        t0,
    );
    door.events
        .push_back(DoorEvent::Updated(sample_door_view(Vec::new())));
    let _ = drain_door_events_at(&mut state, &mut door, t0 + Duration::from_millis(20));
    assert!(matches!(
        state.modal,
        Some(ModalState::ApproveEscalation {
            from_live_door: false,
            ..
        })
    ));
}

#[test]
fn standalone_door_decline_emits_decline_door_drop_action() {
    let t0 = Instant::now();
    let t_ready = t0 + CONFIRM_ENTER_DEBOUNCE;
    let door_hex = "01".repeat(16);

    // 1. Standalone ApproveKnock Decline (`n`) emits KeyAction::DeclineDoorDrop.
    let mut state = sample_populated_state();
    state.open_modal_at(
        ModalState::ApproveKnock {
            pen_slug: "homepen".to_owned(),
            door_id_hex: door_hex.clone(),
            knock_id: "kk-1".to_owned(),
            door_kind: DoorKind::JoinPen,
            handle: "dave".to_owned(),
            device_name: "dave-box".to_owned(),
            fingerprint: "1122-3344-5566-7788".to_owned(),
            wants_host: false,
            client_only: false,
            sas_code: "123-456".to_owned(),
            is_owner_handle_collision: false,
            pending_restore_member_id: None,
            from_live_door: false,
            input: ModalInput::new("n"),
            error: None,
        },
        t0,
    );
    assert_eq!(
        press(&mut state, KeyCode::Enter, t_ready),
        KeyAction::DeclineDoorDrop {
            pen_slug: "homepen".to_owned(),
            door_id_hex: door_hex.clone(),
            knock_id: "kk-1".to_owned(),
        }
    );

    // 2. Standalone ApproveEscalation Decline (`n`) also emits KeyAction::DeclineDoorDrop.
    state.open_modal_at(
        ModalState::ApproveEscalation {
            pen_slug: "homepen".to_owned(),
            door_id_hex: door_hex.clone(),
            knock_id: "kk-2".to_owned(),
            handle: "dave".to_owned(),
            device_name: "dave-srv".to_owned(),
            fingerprint: "1122-3344-5566-7788".to_owned(),
            client_only: false,
            required_token: "SERVER".to_owned(),
            restore_member_id: None,
            from_live_door: false,
            input: ModalInput::new("n"),
            error: None,
        },
        t0,
    );
    assert_eq!(
        press(&mut state, KeyCode::Enter, t_ready),
        KeyAction::DeclineDoorDrop {
            pen_slug: "homepen".to_owned(),
            door_id_hex: door_hex,
            knock_id: "kk-2".to_owned(),
        }
    );
}

#[tokio::test]
async fn vt100_pobox_open_rejects_out_of_range_max_drops_fail_closed() {
    use super::pobox_door::PoboxDoorController;

    let fx = setup_pobox_tui_fixture("range-fail-closed").await;
    let mut owner_door = PoboxDoorController::new(fx.state_dir.clone(), true);
    let mut member_door = PoboxDoorController::new(fx.member_state_dir.clone(), true);

    for bad in [0u8, 101u8] {
        let owner_err = owner_door
            .open("farm", 3600, bad, false)
            .await
            .expect_err("owner open must reject out-of-range max_drops fail-closed");
        assert!(
            owner_err.to_string().contains("max_drops"),
            "unexpected owner error for {bad}: {owner_err}"
        );
        let member_err = member_door
            .open("farm", 3600, bad, false)
            .await
            .expect_err("member open must reject out-of-range max_drops fail-closed");
        assert!(
            member_err.to_string().contains("max_drops"),
            "unexpected member error for {bad}: {member_err}"
        );
    }
    assert!(fx.mock.lock().unwrap().doors.is_empty());
}

#[tokio::test]
async fn vt100_pobox_streaming_door_never_auto_closes_and_decline_acks_server_drop() {
    use super::commands::execute_decline_door_drop;
    use super::pobox_door::{PoboxDoorController, parse_door_id_hex};

    let fx = setup_pobox_tui_fixture("streaming-decline").await;
    let ctx = CommandContext {
        state_dir: fx.state_dir.clone(),
        using_default_state_dir: false,
        allow_insecure_http: true,
        config: crate::config::HogmanConfig::default(),
        owner_unlock_cache: std::sync::Arc::new(crate::state::OwnerUnlockCache::new()),
    };
    let mut door = PoboxDoorController::new(fx.state_dir.clone(), true)
        .with_poll_interval(Duration::from_millis(25));

    // 1. Open JoinPen door with pending buffer cap = 2.
    let active = door.open("farm", 3600, 2, false).await.unwrap();
    let door_id = parse_door_id_hex(&active.window_id_hex).unwrap();
    let door_hex = active.window_id_hex.clone();

    // 2. Fill pending buffer (2/2): bob + mallory.
    let bob =
        submit_test_join_knock(&fx.registry_url, &active.door_code, "bob", "bob-box", false).await;
    let mallory = submit_test_join_knock(
        &fx.registry_url,
        &active.door_code,
        "mallory",
        "mal-box",
        false,
    )
    .await;

    let mut state = TuiState::new(
        Some("farm".to_owned()),
        load_tui_snapshot(&fx.state_dir, false, &ctx.config).await,
    );
    state.active_door = Some(active.clone());

    let mut both_arrived = false;
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        drain_door_events_at(&mut state, &mut door, Instant::now());
        if state.queued_door_knocks.len() == 2 {
            both_arrived = true;
            break;
        }
    }
    assert!(both_arrived, "expected live poller to deliver both knocks");
    let mallory_knock_id = state
        .queued_door_knocks
        .iter()
        .find(|k| k.handle == "mallory")
        .expect("mallory knock")
        .knock_id
        .clone();
    let bob_knock_id = state
        .queued_door_knocks
        .iter()
        .find(|k| k.handle == "bob")
        .expect("bob knock")
        .knock_id
        .clone();
    assert_ne!(mallory_knock_id, mallory.device_pubkey.to_hex());
    assert_ne!(bob_knock_id, bob.device_pubkey.to_hex());

    // 3. Decline mallory -> acks & deletes mallory's drop on server, freeing 1 buffer slot!
    let dec = door
        .resolve_knock(DoorKnockDecision::Decline {
            door_id_hex: door_hex.clone(),
            knock_id: mallory_knock_id,
        })
        .await
        .unwrap();
    assert_eq!(dec, DoorKnockResolution::Declined);
    assert_eq!(
        fx.mock
            .lock()
            .unwrap()
            .doors
            .get(&door_hex)
            .unwrap()
            .1
            .len(),
        1,
        "declining a live knock must delete the drop on the server"
    );

    // 4. Stream carol into the freed slot and approve both bob & carol -> door MUST NOT auto-close!
    let carol = submit_test_join_knock(
        &fx.registry_url,
        &active.door_code,
        "carol",
        "carol-box",
        false,
    )
    .await;
    let res_bob = door
        .resolve_knock(DoorKnockDecision::Approve {
            door_id_hex: door_hex.clone(),
            knock_id: bob_knock_id,
            client_only: false,
            confirm_owner_handle: false,
            confirm_restore_handle: None,
        })
        .await
        .unwrap();
    assert!(matches!(
        res_bob,
        DoorKnockResolution::ApprovedJoin {
            door_closed: false,
            ..
        }
    ));

    let carol_refresh = execute_refresh_approvals(ctx.clone(), "farm".to_owned(), false).await;
    let carol_knock_id = carol_refresh
        .updated_approvals
        .expect("carol approvals")
        .1
        .items
        .into_iter()
        .find_map(|item| match item {
            PendingRequestItem::JoinDrop {
                handle, knock_id, ..
            } if handle == "carol" => Some(knock_id),
            _ => None,
        })
        .expect("expected carol JoinDrop");
    assert_ne!(carol_knock_id, carol.device_pubkey.to_hex());

    let carol_rep = execute_commit_join_approval(
        ctx.clone(),
        "farm".to_owned(),
        door_hex.clone(),
        carol_knock_id,
        false,
        false,
        None,
    )
    .await;
    assert!(
        carol_rep.close_live_door_id.is_none(),
        "multi-device door (max_drops=2) must NOT auto-close after streaming 3 drops"
    );
    let kc = crate::state::open_device_keychains(&fx.state_dir).unwrap();
    assert!(
        crate::state::load_door_secret(&kc, &door_id)
            .unwrap()
            .is_some()
    );
    assert!(fx.mock.lock().unwrap().close_calls.is_empty());

    // 5. Submit 4th knock (`dave`) and decline via standalone `execute_decline_door_drop` ->
    //    deletes drop on server and returns resolved_request!
    let dave = submit_test_join_knock(
        &fx.registry_url,
        &active.door_code,
        "dave",
        "dave-box",
        false,
    )
    .await;
    assert_eq!(
        fx.mock
            .lock()
            .unwrap()
            .doors
            .get(&door_hex)
            .unwrap()
            .1
            .len(),
        1
    );
    let dave_knock_id = {
        let st = fx.mock.lock().unwrap();
        hex::encode(hogman_dag::pobox::compute_door_drop_id(
            &st.doors.get(&door_hex).unwrap().1[0],
        ))
    };
    assert_ne!(dave_knock_id, dave.device_pubkey.to_hex());
    let dec_rep = execute_decline_door_drop(
        ctx.clone(),
        "farm".to_owned(),
        door_hex.clone(),
        dave_knock_id.clone(),
    )
    .await;
    assert_eq!(
        dec_rep.resolved_request,
        Some(("farm".to_owned(), Some(door_hex.clone()), dave_knock_id))
    );
    assert!(
        fx.mock
            .lock()
            .unwrap()
            .doors
            .get(&door_hex)
            .unwrap()
            .1
            .is_empty(),
        "standalone decline must delete the drop on the server"
    );

    // 6. Stop live poller before testing passive vs recovery inspection so poller doesn't race.
    drop(door);
    let junk = b"corrupt-pobox-drop".to_vec();
    let junk_id = hogman_dag::pobox::compute_door_drop_id(&junk);
    fx.mock
        .lock()
        .unwrap()
        .doors
        .get_mut(&door_hex)
        .unwrap()
        .1
        .push(junk);

    // Passive refresh (`auto_handle_recovery = false`) MUST NEVER mutate server drops!
    let _ = execute_refresh_approvals(ctx.clone(), "farm".to_owned(), false).await;
    assert_eq!(
        fx.mock
            .lock()
            .unwrap()
            .doors
            .get(&door_hex)
            .unwrap()
            .1
            .len(),
        1,
        "passive refresh must NOT ack/delete server drops"
    );

    // Recovery refresh (`auto_handle_recovery = true`) DOES ack corrupt drops on JoinPen doors!
    let _ = execute_refresh_approvals(ctx, "farm".to_owned(), true).await;
    assert!(
        fx.mock
            .lock()
            .unwrap()
            .doors
            .get(&door_hex)
            .unwrap()
            .1
            .is_empty(),
        "recovery refresh must ack invalid drops on JoinPen doors"
    );
    assert!(fx.mock.lock().unwrap().acked_door_drops.contains(&junk_id));
}

#[tokio::test]
async fn vt100_pobox_reknock_after_decline_same_device_appears_and_approves() {
    use super::pobox_door::PoboxDoorController;

    let fx = setup_pobox_tui_fixture("reknock-decline").await;
    let config = crate::config::HogmanConfig::default();
    let mut door = PoboxDoorController::new(fx.state_dir.clone(), true)
        .with_poll_interval(Duration::from_millis(25));
    let active = door.open("farm", 3600, 5, false).await.unwrap();
    let door_hex = active.window_id_hex.clone();

    // Persistent joiner identity so both knocks come from the EXACT SAME `pk_device`!
    let rnd: [u8; 8] = hogman_dag::crypto::random_bytes().expect("rng");
    let joiner_dir = std::env::temp_dir().join(format!("hm-vt100-reknock-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&joiner_dir).unwrap();
    let mut joiner_store = crate::state::ClientStore::open(joiner_dir.clone()).unwrap();
    let joiner_kc = crate::state::InMemoryKeychain::new();
    let client =
        crate::registry_client::RegistryClient::new(fx.registry_url.clone(), true).unwrap();

    let k1 = crate::ops::pobox_door::submit_pobox_knock(
        &mut joiner_store,
        &joiner_kc,
        &client,
        &active.door_code,
        "bob",
        "bob-box",
        false,
        true,
    )
    .await
    .unwrap();

    let mut state = TuiState::new(
        Some("farm".to_owned()),
        load_tui_snapshot(&fx.state_dir, false, &config).await,
    );
    state.active_door = Some(active.clone());

    let mut arrived1 = false;
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        drain_door_events_at(&mut state, &mut door, Instant::now());
        if state.queued_door_knocks.len() == 1 {
            arrived1 = true;
            break;
        }
    }
    assert!(arrived1, "expected first knock to arrive");
    let id1 = state.queued_door_knocks[0].knock_id.clone();
    assert_ne!(id1, k1.device_pubkey.to_hex());

    // Decline first knock -> acked on server, removed locally.
    assert_eq!(
        door.resolve_knock(DoorKnockDecision::Decline {
            door_id_hex: door_hex.clone(),
            knock_id: id1.clone(),
        })
        .await
        .unwrap(),
        DoorKnockResolution::Declined
    );
    // Drain any pre-Decline duplicate poll events queued before resolve_knock acquired
    // poll_resolve_lock, then clear id1 from local UI state before the re-knock.
    drain_door_events_at(&mut state, &mut door, Instant::now());
    state.remove_resolved_request("farm", Some(&door_hex), &id1);
    assert!(
        fx.mock
            .lock()
            .unwrap()
            .doors
            .get(&door_hex)
            .unwrap()
            .1
            .is_empty()
    );

    // Same `pk_device` re-knocks (fresh `drop_id`) -> MUST NOT be suppressed by dismissed_knocks!
    let k2 = crate::ops::pobox_door::submit_pobox_knock(
        &mut joiner_store,
        &joiner_kc,
        &client,
        &active.door_code,
        "bob",
        "bob-box",
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(k1.device_pubkey, k2.device_pubkey);

    let mut arrived2 = false;
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        drain_door_events_at(&mut state, &mut door, Instant::now());
        if state.queued_door_knocks.len() == 1 {
            arrived2 = true;
            break;
        }
    }
    assert!(
        arrived2,
        "legitimate re-knock after Decline from same pk_device must appear in pending_knocks"
    );
    let id2 = state.queued_door_knocks[0].knock_id.clone();
    assert_ne!(id2, id1);

    let approved = door
        .resolve_knock(DoorKnockDecision::Approve {
            door_id_hex: door_hex,
            knock_id: id2,
            client_only: false,
            confirm_owner_handle: false,
            confirm_restore_handle: None,
        })
        .await
        .unwrap();
    assert!(matches!(
        approved,
        DoorKnockResolution::ApprovedJoin { ref handle, .. } if handle == "bob"
    ));

    let _ = std::fs::remove_dir_all(&joiner_dir);
}

#[tokio::test]
async fn vt100_pobox_duplicate_drops_same_device_isolate_decline_and_commit_exact_drop() {
    use super::pobox_door::PoboxDoorController;

    let fx = setup_pobox_tui_fixture("dup-same-pk").await;
    let config = crate::config::HogmanConfig::default();
    let mut door = PoboxDoorController::new(fx.state_dir.clone(), true)
        .with_poll_interval(Duration::from_millis(25));
    let active = door.open("farm", 3600, 5, false).await.unwrap();
    let door_hex = active.window_id_hex.clone();

    let rnd: [u8; 8] = hogman_dag::crypto::random_bytes().expect("rng");
    let joiner_dir = std::env::temp_dir().join(format!("hm-vt100-dup-pk-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&joiner_dir).unwrap();
    let mut joiner_store = crate::state::ClientStore::open(joiner_dir.clone()).unwrap();
    let joiner_kc = crate::state::InMemoryKeychain::new();
    let client =
        crate::registry_client::RegistryClient::new(fx.registry_url.clone(), true).unwrap();

    // Same `pk_device` submits two knocks with different handles/device_names/SAS!
    let k1 = crate::ops::pobox_door::submit_pobox_knock(
        &mut joiner_store,
        &joiner_kc,
        &client,
        &active.door_code,
        "bob-one",
        "box-1",
        false,
        true,
    )
    .await
    .unwrap();
    let k2 = crate::ops::pobox_door::submit_pobox_knock(
        &mut joiner_store,
        &joiner_kc,
        &client,
        &active.door_code,
        "bob-two",
        "box-2",
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(k1.device_pubkey, k2.device_pubkey);

    let mut state = TuiState::new(
        Some("farm".to_owned()),
        load_tui_snapshot(&fx.state_dir, false, &config).await,
    );
    state.active_door = Some(active.clone());

    let mut both_arrived = false;
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        drain_door_events_at(&mut state, &mut door, Instant::now());
        if state.queued_door_knocks.len() == 2 {
            both_arrived = true;
            break;
        }
    }
    assert!(
        both_arrived,
        "two drops from same pk_device must both surface with distinct drop_id knock_ids"
    );
    let drop1_view = state
        .queued_door_knocks
        .iter()
        .find(|k| k.handle == "bob-one")
        .unwrap()
        .clone();
    let drop2_view = state
        .queued_door_knocks
        .iter()
        .find(|k| k.handle == "bob-two")
        .unwrap()
        .clone();
    assert_ne!(drop1_view.knock_id, drop2_view.knock_id);
    assert_eq!(drop1_view.sas_code, k1.sas);
    assert_eq!(drop2_view.sas_code, k2.sas);

    // Declining `drop_1` acks ONLY `drop_1` and MUST NOT suppress `drop_2`!
    assert_eq!(
        door.resolve_knock(DoorKnockDecision::Decline {
            door_id_hex: door_hex.clone(),
            knock_id: drop1_view.knock_id.clone(),
        })
        .await
        .unwrap(),
        DoorKnockResolution::Declined
    );
    state.remove_resolved_request("farm", Some(&door_hex), &drop1_view.knock_id);
    assert_eq!(
        fx.mock
            .lock()
            .unwrap()
            .doors
            .get(&door_hex)
            .unwrap()
            .1
            .len(),
        1,
        "declining drop_1 must delete only drop_1"
    );

    // Submit a 3rd drop from the same `pk_device` so 2 drops (`bob-two`, `bob-three`) coexist.
    let k3 = crate::ops::pobox_door::submit_pobox_knock(
        &mut joiner_store,
        &joiner_kc,
        &client,
        &active.door_code,
        "bob-three",
        "box-3",
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(k2.device_pubkey, k3.device_pubkey);

    let mut pair_arrived = false;
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        drain_door_events_at(&mut state, &mut door, Instant::now());
        if state.queued_door_knocks.len() == 2
            && state
                .queued_door_knocks
                .iter()
                .any(|k| k.handle == "bob-two")
            && state
                .queued_door_knocks
                .iter()
                .any(|k| k.handle == "bob-three")
        {
            pair_arrived = true;
            break;
        }
    }
    assert!(
        pair_arrived,
        "drop_2 must remain visible alongside new drop_3 from same pk_device"
    );
    let drop3_view = state
        .queued_door_knocks
        .iter()
        .find(|k| k.handle == "bob-three")
        .unwrap()
        .clone();
    assert_ne!(drop2_view.knock_id, drop3_view.knock_id);

    // Approve `drop_3` specifically -> MUST commit `bob-three` / `box-3` (zero bait-and-switch)!
    let approved = door
        .resolve_knock(DoorKnockDecision::Approve {
            door_id_hex: door_hex,
            knock_id: drop3_view.knock_id,
            client_only: false,
            confirm_owner_handle: false,
            confirm_restore_handle: None,
        })
        .await
        .unwrap();
    assert!(matches!(
        approved,
        DoorKnockResolution::ApprovedJoin {
            ref handle,
            ref device_name,
            ..
        } if handle == "bob-three" && device_name == "box-3"
    ));

    let _ = std::fs::remove_dir_all(&joiner_dir);
}

#[tokio::test]
async fn vt100_pobox_resolve_knock_fails_closed_on_mismatched_door_or_missing_drop() {
    use super::pobox_door::PoboxDoorController;

    let fx = setup_pobox_tui_fixture("resolve-fail-closed").await;
    let config = crate::config::HogmanConfig::default();
    let mut door = PoboxDoorController::new(fx.state_dir.clone(), true)
        .with_poll_interval(Duration::from_millis(25));

    // 1. No active door -> Decline MUST fail closed (never silently return Ok(Declined)!).
    let no_door_err = door
        .resolve_knock(DoorKnockDecision::Decline {
            door_id_hex: "11".repeat(16),
            knock_id: "22".repeat(32),
        })
        .await
        .expect_err("Decline with no active door must fail closed");
    assert!(no_door_err.to_string().contains("no active PO Box door"));

    // 2. Active door with 1 pending knock -> mismatched door_id_hex MUST fail closed for both
    //    Decline and Approve, leaving the server drop untouched!
    let active = door.open("farm", 3600, 5, false).await.unwrap();
    let door_hex = active.window_id_hex.clone();
    let _bob =
        submit_test_join_knock(&fx.registry_url, &active.door_code, "bob", "bob-box", false).await;

    let mut state = TuiState::new(
        Some("farm".to_owned()),
        load_tui_snapshot(&fx.state_dir, false, &config).await,
    );
    state.active_door = Some(active);
    let mut arrived = false;
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        drain_door_events_at(&mut state, &mut door, Instant::now());
        if state.queued_door_knocks.len() == 1 {
            arrived = true;
            break;
        }
    }
    assert!(arrived);
    let bob_knock_id = state.queued_door_knocks[0].knock_id.clone();

    let mismatch_dec = door
        .resolve_knock(DoorKnockDecision::Decline {
            door_id_hex: "ff".repeat(16),
            knock_id: bob_knock_id.clone(),
        })
        .await
        .expect_err("Decline with mismatched door_id_hex must fail closed");
    assert!(mismatch_dec.to_string().contains("does not match"));

    let mismatch_app = door
        .resolve_knock(DoorKnockDecision::Approve {
            door_id_hex: "ff".repeat(16),
            knock_id: bob_knock_id,
            client_only: false,
            confirm_owner_handle: false,
            confirm_restore_handle: None,
        })
        .await
        .expect_err("Approve with mismatched door_id_hex must fail closed");
    assert!(mismatch_app.to_string().contains("does not match"));

    // 3. Matching door_id_hex with missing knock_id -> MUST fail closed!
    let missing_dec = door
        .resolve_knock(DoorKnockDecision::Decline {
            door_id_hex: door_hex.clone(),
            knock_id: "00".repeat(32),
        })
        .await
        .expect_err("Decline with missing knock_id must fail closed");
    assert!(missing_dec.to_string().contains("no longer available"));

    // Server drop was NEVER acked/deleted by any failed resolve_knock call.
    assert_eq!(
        fx.mock
            .lock()
            .unwrap()
            .doors
            .get(&door_hex)
            .unwrap()
            .1
            .len(),
        1
    );
    assert!(fx.mock.lock().unwrap().acked_door_drops.is_empty());
}

#[tokio::test]
async fn vt100_pobox_add_own_device_acks_invalid_and_wants_host_drops_unwedging_slot() {
    use super::pobox_door::PoboxDoorController;
    use hogman_dag::pobox::{
        KnockPayload, POBOX_VERSION, compute_door_drop_id, parse_door_key, seal_door_drop,
        verify_door_payload_bytes,
    };
    use hogman_dag::{CanonicalCbor, Ed25519Signature, HybridKemKeyPair, SigAlg, sign_device_pop};

    let fx = setup_pobox_tui_fixture("add-own-unwedge").await;
    let member_ctx = CommandContext {
        state_dir: fx.member_state_dir.clone(),
        using_default_state_dir: false,
        allow_insecure_http: true,
        config: crate::config::HogmanConfig::default(),
        owner_unlock_cache: std::sync::Arc::new(crate::state::OwnerUnlockCache::new()),
    };
    let mut mem_door = PoboxDoorController::new(fx.member_state_dir.clone(), true)
        .with_poll_interval(Duration::from_millis(25));
    let opened = mem_door.open("farm", 3600, 1, true).await.unwrap();
    assert_eq!(opened.door_kind, DoorKind::AddOwnDevice);
    assert_eq!(opened.max_knocks, 1);
    let door_hex = opened.window_id_hex.clone();

    // 1. Inject corrupt drop wedging the 1/1 AddOwnDevice slot -> live poller MUST ack it!
    let junk = b"corrupt-add-own-drop".to_vec();
    let junk_id = compute_door_drop_id(&junk);
    fx.mock
        .lock()
        .unwrap()
        .doors
        .get_mut(&door_hex)
        .unwrap()
        .1
        .push(junk);

    let mut unwedged_corrupt = false;
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let st = fx.mock.lock().unwrap();
        if st.acked_door_drops.contains(&junk_id) && st.doors.get(&door_hex).unwrap().1.is_empty() {
            unwedged_corrupt = true;
            break;
        }
    }
    assert!(
        unwedged_corrupt,
        "poll_door_once must ack invalid drops on 1/1 AddOwnDevice doors to un-wedge the slot"
    );

    // 2. Inject a validly sealed drop from an already-active device (`fx.sk_member`) wedging the
    //    1/1 slot -> live poller MUST ack it too so the 1/1 slot is never wedged!
    let (parsed_door_id, payload_pin, door_secret) = parse_door_key(&opened.door_code).unwrap();
    let door_cbor = fx
        .mock
        .lock()
        .unwrap()
        .doors
        .get(&door_hex)
        .unwrap()
        .0
        .clone();
    let door_payload =
        verify_door_payload_bytes(&door_cbor, &parsed_door_id, &payload_pin).unwrap();
    let active_kem = HybridKemKeyPair::generate().unwrap();
    let active_ek = active_kem.public_key().unwrap();
    let mut active_knock = KnockPayload {
        version: POBOX_VERSION,
        door_id: parsed_door_id,
        group_id: fx.group_id,
        opener_pubkey: fx.sk_member.public_key(),
        pk_device: fx.sk_member.public_key(),
        device_key_alg: SigAlg::Ed25519,
        ek_device: active_ek.clone(),
        device_pop: sign_device_pop(&fx.sk_member, &fx.group_id, &active_ek).unwrap(),
        handle: "alice".to_owned(),
        device_name: "dup-active".to_owned(),
        wants_host: false,
        sent_at_unix: crate::ops::unix_now_secs(),
        sig: Ed25519Signature([0u8; 64]),
    };
    active_knock.sign(&fx.sk_member).unwrap();
    let active_raw = seal_door_drop(&door_payload, &door_secret, &active_knock)
        .unwrap()
        .to_canonical_cbor()
        .unwrap();
    let active_id = compute_door_drop_id(&active_raw);
    fx.mock
        .lock()
        .unwrap()
        .doors
        .get_mut(&door_hex)
        .unwrap()
        .1
        .push(active_raw);

    let mut unwedged_active = false;
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let st = fx.mock.lock().unwrap();
        if st.acked_door_drops.contains(&active_id) && st.doors.get(&door_hex).unwrap().1.is_empty()
        {
            unwedged_active = true;
            break;
        }
    }
    assert!(
        unwedged_active,
        "poll_door_once must ack already-active drops on AddOwnDevice doors"
    );

    // 3. Stop poller and verify `inspect_pen_pending_approvals`: passive does NOT mutate server,
    //    recovery (`auto_handle_recovery = true`) DOES ack invalid drops on AddOwnDevice!
    drop(mem_door);
    let junk2 = b"corrupt-add-own-drop-2".to_vec();
    let junk2_id = compute_door_drop_id(&junk2);
    fx.mock
        .lock()
        .unwrap()
        .doors
        .get_mut(&door_hex)
        .unwrap()
        .1
        .push(junk2);

    let _ = execute_refresh_approvals(member_ctx.clone(), "farm".to_owned(), false).await;
    assert_eq!(
        fx.mock
            .lock()
            .unwrap()
            .doors
            .get(&door_hex)
            .unwrap()
            .1
            .len(),
        1,
        "passive refresh on AddOwnDevice must NEVER mutate server state"
    );

    let _ = execute_refresh_approvals(member_ctx, "farm".to_owned(), true).await;
    assert!(
        fx.mock
            .lock()
            .unwrap()
            .doors
            .get(&door_hex)
            .unwrap()
            .1
            .is_empty(),
        "recovery refresh on AddOwnDevice must ack invalid drops"
    );
    assert!(fx.mock.lock().unwrap().acked_door_drops.contains(&junk2_id));

    // 4. Member's real device can now knock cleanly on the un-wedged 1/1 slot!
    let phone = submit_test_join_knock(
        &fx.registry_url,
        &opened.door_code,
        "alice",
        "alice-real-phone",
        false,
    )
    .await;
    assert_eq!(phone.device_name, "alice-real-phone");
    assert_eq!(
        fx.mock
            .lock()
            .unwrap()
            .doors
            .get(&door_hex)
            .unwrap()
            .1
            .len(),
        1
    );
}

#[tokio::test]
async fn vt100_pobox_add_own_device_rejects_max_drops_gt_1_and_stale_owner_after_rotate() {
    use super::pobox_door::PoboxDoorController;
    use hogman_dag::{
        Ed25519SecretKey, Gmk, HybridKemKeyPair, LogOp, PROTOCOL_VERSION, RotateOwnerOp, SigAlg,
        UnsignedLogEntry, compute_key_commit, compute_owner_ek_hash, encrypt_directory,
        sign_acme_owner_rotate, sign_epoch_freshness_attestation, sign_pen_slug_binding, wrap_gmk,
    };
    use std::collections::BTreeSet;

    let fx = setup_pobox_tui_fixture("p1-3-tui").await;

    // 1. Non-owner passing bare `own_device = false` fails closed with `--own-device` hint, and
    //    passing `own_device = true` with `max_drops = 2 / 10 / 100` MUST fail closed in PoboxDoorController::open.
    let mut mem_door = PoboxDoorController::new(fx.member_state_dir.clone(), true);
    let bare_err = mem_door
        .open("farm", 3600, 1, false)
        .await
        .expect_err("non-owner bare open must fail closed");
    assert_eq!(
        bare_err.to_string(),
        "Only the pen owner can invite new members. To add another device of your own, run: hogman open --own-device --pen farm"
    );
    for bad in [2u8, 10, 100] {
        let err = mem_door
            .open("farm", 3600, bad, true)
            .await
            .expect_err("non-owner max_drops > 1 on own_device must fail closed");
        assert!(
            err.to_string()
                .contains("AddOwnDevice doors only support max_drops = 1"),
            "unexpected error for {bad}: {err}"
        );
    }
    assert!(fx.mock.lock().unwrap().doors.is_empty());

    // 2. Remote `RotateOwner` rotates ownership away from the owner device while keeping its
    //    device key active. Stale local owner calling `PoboxDoorController::open("farm", 3600, 100)`
    //    (as `OpenDoorConfig` would before snapshot refresh) MUST fail closed instead of opening
    //    an `AddOwnDevice` door with `max_drops = 100`!
    let mut owner_store = crate::state::ClientStore::open(fx.state_dir.clone()).unwrap();
    let state = owner_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    let owner_rec = owner_store.get_pen(&fx.group_id).unwrap().clone();
    let sk_owner_new = Ed25519SecretKey::generate().unwrap();
    let owner_kp_new = HybridKemKeyPair::generate().unwrap();
    let owner_ek_new = owner_kp_new.public_key().unwrap();
    let owner_ek_hash_new = compute_owner_ek_hash(&owner_ek_new).unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let mut dir2 = owner_rec.directory.clone().unwrap();
    dir2.owner_ek = Some(owner_ek_new);
    dir2.pen_slug_binding =
        Some(sign_pen_slug_binding(&sk_owner_new, fx.group_id, 2, "farm").unwrap());
    let enc_dir2 = encrypt_directory(&gmk2, &fx.group_id, 2, 2, 2, &fx.pk_recovery, &dir2).unwrap();
    let rec_wrap2 = wrap_gmk(&gmk2, &fx.ek_recovery, &fx.group_id, 2, 2, &fx.pk_recovery).unwrap();
    let rotate_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: fx.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(rec_wrap2.wrap_alg),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: sk_owner_new.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&fx.group_id, 2, 2, &gmk2),
            recovery_wrap: rec_wrap2,
            directory: enc_dir2,
            ns1_rotate_sig: sign_acme_owner_rotate(
                &fx.sk_recovery,
                &fx.group_id,
                2,
                &sk_owner_new.public_key(),
            ),
            freshness_attestation: sign_epoch_freshness_attestation(
                &fx.sk_recovery,
                fx.group_id,
                2,
                1,
                state.head_seq(),
                state.head_hash().0,
                crate::ops::unix_now_secs() - 10,
            )
            .unwrap(),
            owner_ek_hash: Some(owner_ek_hash_new),
        })),
    }
    .sign(&fx.sk_recovery)
    .unwrap();
    fx.mock
        .lock()
        .unwrap()
        .entries
        .push((rotate_entry.body.seq, rotate_entry));

    let mut stale_owner_door = PoboxDoorController::new(fx.state_dir.clone(), true);
    let err = stale_owner_door
        .open("farm", 3600, 100, false)
        .await
        .expect_err("stale local owner after RotateOwner must fail closed on bare open");
    assert_eq!(
        err.to_string(),
        "Only the pen owner can invite new members. To add another device of your own, run: hogman open --own-device --pen farm"
    );
    assert!(fx.mock.lock().unwrap().doors.is_empty());
}

#[tokio::test]
async fn vt100_pobox_attach_reconstructs_key_polls_knocks_and_handles_edge_cases() {
    use super::pobox_door::PoboxDoorController;
    use crate::ops::pobox_door::open_pobox_door;
    use crate::state::{
        ClientStore, KeychainSlot, KeychainStore, open_device_keychains, list_door_index,
        load_door_secret,
    };

    let fx = setup_pobox_tui_fixture("door-reattach").await;
    let config = crate::config::HogmanConfig::default();

    // 1. Open a PO Box door outside `vt100` (simulating shell `hogman open`).
    let opened = {
        let mut store = ClientStore::open(fx.state_dir.clone()).unwrap();
        let kc = open_device_keychains(&fx.state_dir).unwrap();
        open_pobox_door(&mut store, &kc, "farm", 600, Some(10), false, true)
            .await
            .unwrap()
    };
    let door_hex = hex::encode(opened.door_id);

    // Snapshot sees the shell-opened door in `open_doors_by_pen`.
    let snap = load_tui_snapshot(&fx.state_dir, false, &config).await;
    assert_eq!(
        snap.open_doors_by_pen
            .get("farm")
            .map(|b| b.door_id_hex.as_str()),
        Some(door_hex.as_str())
    );

    // 2. Fresh `PoboxDoorController::attach` reconstructs exact `hgd1.` key and starts live poller.
    let mut door = PoboxDoorController::new(fx.state_dir.clone(), true)
        .with_poll_interval(Duration::from_millis(25));
    let attached = match door.attach("farm", &door_hex).await.unwrap() {
        AttachDoorOutcome::Attached(view) => view,
        other => panic!("expected Attached, got {other:?}"),
    };
    assert_eq!(attached.window_id_hex, door_hex);
    assert_eq!(attached.door_code, *opened.door_key);
    assert_eq!(attached.door_kind, DoorKind::JoinPen);
    assert_eq!(attached.max_knocks, 10);

    // Submit a knock using the reconstructed key and verify the attached live poller delivers it!
    let dave = submit_test_join_knock(
        &fx.registry_url,
        &attached.door_code,
        "dave",
        "dave-laptop",
        false,
    )
    .await;
    let mut delivered = None;
    for _ in 0..80 {
        while let Some(ev) = door.poll_event() {
            if let DoorEvent::Updated(view) = ev
                && view
                    .pending_knocks
                    .iter()
                    .any(|k| k.handle == "dave" && k.sas_code == dave.sas)
            {
                delivered = Some(view);
                break;
            }
        }
        if delivered.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        delivered.is_some(),
        "attached live poller must deliver incoming knocks"
    );

    // Close attached door cleanly and verify both remote & local secret are cleared.
    let close_msg = door.close(Some("farm"), None).await.unwrap();
    assert!(close_msg.contains("Closed door"));
    assert!(fx.mock.lock().unwrap().doors.is_empty());

    // 3. Remotely closed door -> `attach` returns `RemoteClosedOrExpired` and wipes stale local index.
    let opened2 = {
        let mut store = ClientStore::open(fx.state_dir.clone()).unwrap();
        let kc = open_device_keychains(&fx.state_dir).unwrap();
        open_pobox_door(&mut store, &kc, "farm", 600, Some(10), false, true)
            .await
            .unwrap()
    };
    let door2_hex = hex::encode(opened2.door_id);
    fx.mock.lock().unwrap().doors.clear();
    let outcome2 = door.attach("farm", &door2_hex).await.unwrap();
    assert_eq!(outcome2, AttachDoorOutcome::RemoteClosedOrExpired);
    {
        let store = ClientStore::open(fx.state_dir.clone()).unwrap();
        let kc = open_device_keychains(&fx.state_dir).unwrap();
        assert!(list_door_index(&store).unwrap().is_empty());
        assert!(load_door_secret(&kc, &opened2.door_id).unwrap().is_none());
    }

    // 4. Missing keychain secret -> `attach` returns `MissingLocalSecret`.
    let opened3 = {
        let mut store = ClientStore::open(fx.state_dir.clone()).unwrap();
        let kc = open_device_keychains(&fx.state_dir).unwrap();
        open_pobox_door(&mut store, &kc, "farm", 600, Some(10), false, true)
            .await
            .unwrap()
    };
    let door3_hex = hex::encode(opened3.door_id);
    {
        let kc = open_device_keychains(&fx.state_dir).unwrap();
        kc.delete_secret(&KeychainSlot::door_hybrid_kem(opened3.door_id))
            .unwrap();
    }
    let outcome3 = door.attach("farm", &door3_hex).await.unwrap();
    assert_eq!(outcome3, AttachDoorOutcome::MissingLocalSecret);
    let _ = door.close(Some("farm"), Some(&door3_hex)).await.unwrap();

    // 5. Transient network error -> `attach` STILL attaches locally with reconstructed key and
    //    queues a non-secret warning log.
    let opened4 = {
        let mut store = ClientStore::open(fx.state_dir.clone()).unwrap();
        let kc = open_device_keychains(&fx.state_dir).unwrap();
        open_pobox_door(&mut store, &kc, "farm", 600, Some(10), false, true)
            .await
            .unwrap()
    };
    let door4_hex = hex::encode(opened4.door_id);
    let dead_port = {
        let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        sock.local_addr().unwrap().port()
    };
    let orig_url = {
        let mut store = ClientStore::open(fx.state_dir.clone()).unwrap();
        let mut rec = store.get_pen(&fx.group_id).unwrap().clone();
        let orig = rec.registry_url.clone();
        rec.registry_url = url::Url::parse(&format!("http://127.0.0.1:{dead_port}")).unwrap();
        store.upsert_pen(rec).unwrap();
        orig
    };
    let attached4 = match door.attach("farm", &door4_hex).await.unwrap() {
        AttachDoorOutcome::Attached(view) => view,
        other => panic!("offline/transient attach must still succeed locally, got {other:?}"),
    };
    assert_eq!(attached4.door_code, *opened4.door_key);
    let mut saw_warn = false;
    while let Some(ev) = door.poll_event() {
        if let DoorEvent::Log(LogLevel::Warn, msg) = ev {
            assert!(!msg.contains("hgd1."));
            assert!(!msg.contains(opened4.door_key.as_str()));
            saw_warn = true;
        }
    }
    assert!(
        saw_warn,
        "expected non-secret warning event on registry error"
    );

    // Restore registry URL and close door cleanly.
    {
        let mut store = ClientStore::open(fx.state_dir.clone()).unwrap();
        let mut rec = store.get_pen(&fx.group_id).unwrap().clone();
        rec.registry_url = orig_url;
        store.upsert_pen(rec).unwrap();
    }
    let _ = door.close(Some("farm"), None).await.unwrap();
}

// ---------------------------------------------------------------------------
// 17. Typography Overhaul, Activity Gutter/Dedup, MUD Messages, Unread Badges,
//     and Arrow-Key Tab Navigation
// ---------------------------------------------------------------------------

#[test]
fn activity_tab_renders_gutter_normal_body_hanging_indent_dedup_and_tracing_strip() {
    use ratatui::style::Modifier;

    let theme = Theme::amber();
    let mut state = sample_populated_state();
    state.config.timezone = Vt100Timezone::Utc;
    state.log_lines.clear();
    state.unread_activity_warn = false;

    // 1. format_safe_error redacts hgd1. door keys before sanitizing.
    let safe_err = format_safe_error("Door poll failed", format!("bad key {SAMPLE_DOOR_KEY_94}"));
    assert!(
        !safe_err.contains("hgd1.9kLm"),
        "format_safe_error must redact door keys: {safe_err}"
    );

    // 2. Push OK, WARN (with hanging-indent wrap & indented subline), ERR, INFO, and repeats.
    let ts_base = 12 * 3_600 + 34 * 60; // 12:34 UTC
    state.push_log_at(LogLevel::Ok, "Synced 'homepen': seq=12.", ts_base);
    state.push_log_at(
        LogLevel::Warn,
        "WARNING_BODY_SENTINEL with extra explanatory text that wraps cleanly across a narrow eighty column terminal pane",
        ts_base + 60,
    );
    state.push_log_at(
        LogLevel::Info,
        "       fix: run hogman service install",
        ts_base + 60,
    );
    state.push_log_at(LogLevel::Error, "ERR_BODY_SENTINEL failed", ts_base + 120);
    state.push_log_at(LogLevel::Info, "sync homepen", ts_base + 180);

    // Consecutive duplicate collapsing: 3 identical WARN retries collapse into 1 entry `(×3)`,
    // without re-triggering unread_activity_warn once cleared.
    state.set_right_tab(RightTab::Details);
    state.push_log_at(LogLevel::Warn, "Door poll retrying", ts_base + 240);
    assert!(state.unread_activity_warn);
    state.unread_activity_warn = false;
    state.push_log_at(LogLevel::Warn, "Door poll retrying", ts_base + 300);
    state.push_log_at(LogLevel::Warn, "Door poll retrying", ts_base + 360);
    assert!(
        !state.unread_activity_warn,
        "duplicate retries must not re-trigger unread_activity_warn"
    );
    let last = state.log_lines.last().expect("last log");
    assert_eq!(last.repeat_count, 3);
    assert_eq!(last.timestamp_unix, ts_base + 360);

    // Tracing RFC3339 prefix stripping & level mapping + duplicate collapsing across timestamps.
    push_tracing_line(
        &mut state,
        "2026-12-24T22:34:48.123456Z  WARN hogman_cli::net: relay retry",
    );
    push_tracing_line(
        &mut state,
        "2026-12-24T22:34:50.654321Z  WARN hogman_cli::net: relay retry",
    );
    push_tracing_line(
        &mut state,
        "2026-12-24T22:34:51Z ERROR hogman_cli::net: tunnel closed",
    );
    push_tracing_line(
        &mut state,
        "2026-12-24T22:34:52Z  INFO hogman_cli::net: reconnected",
    );
    let n = state.log_lines.len();
    assert_eq!(state.log_lines[n - 3].level, LogLevel::Warn);
    assert_eq!(state.log_lines[n - 3].text, "hogman_cli::net: relay retry");
    assert_eq!(state.log_lines[n - 3].repeat_count, 2);
    assert_eq!(state.log_lines[n - 2].level, LogLevel::Error);
    assert_eq!(
        state.log_lines[n - 2].text,
        "hogman_cli::net: tunnel closed"
    );
    assert_eq!(state.log_lines[n - 1].level, LogLevel::Info);
    assert_eq!(state.log_lines[n - 1].text, "hogman_cli::net: reconnected");

    // Render Activity tab at 80x32 and inspect badges, normal-weight body, hanging indent,
    // subline attachment, blank separator, and `(×3)` repeat counter.
    state.set_right_tab(RightTab::Activity);
    let term = render_to_terminal(80, 32, &state, &theme);
    let rows = buffer_rows(&term);
    let full = rows.join("\n");

    assert!(
        full.contains("12:34 OK    Synced 'homepen': seq=12."),
        "{full}"
    );
    assert!(full.contains("12:35 WARN  WARNING_BODY_SENTINEL"), "{full}");
    assert!(
        full.contains("12:36 ERR   ERR_BODY_SENTINEL failed"),
        "{full}"
    );
    assert!(full.contains("12:37 INFO  sync homepen"), "{full}");
    assert!(
        full.contains("12:40 WARN  Door poll retrying (×3)"),
        "{full}"
    );
    assert!(full.contains("hogman_cli::net: relay retry (×2)"), "{full}");
    assert!(
        !full.contains("2026-12-24T22:34"),
        "tracing RFC3339 timestamps must be stripped:\n{full}"
    );

    // Warning body text must NOT have Modifier::BOLD; WARN badge MUST have Modifier::BOLD!
    let buf = term.backend().buffer();
    let warn_row_idx = rows
        .iter()
        .position(|r| r.contains("12:35 WARN  WARNING_BODY_SENTINEL"))
        .expect("warn row");
    let warn_row = &rows[warn_row_idx];
    let warn_byte = warn_row.find("WARN").expect("WARN col");
    let warn_x = warn_row[..warn_byte].chars().count() as u16;
    assert!(
        buf.cell((warn_x, warn_row_idx as u16))
            .unwrap()
            .modifier
            .contains(Modifier::BOLD),
        "WARN badge must be BOLD"
    );
    let body_byte = warn_row.find("WARNING_BODY_SENTINEL").expect("body col");
    let body_x = warn_row[..body_byte].chars().count() as u16;
    for dx in 0.."WARNING_BODY_SENTINEL".len() as u16 {
        let cell = buf.cell((body_x + dx, warn_row_idx as u16)).unwrap();
        assert!(
            !cell.modifier.contains(Modifier::BOLD),
            "warning body cell must NOT be BOLD: {cell:?}"
        );
    }

    // Continuation row of wrapped warning must align at hanging indent 12 (same x as body_x)!
    let cont_row = &rows[warn_row_idx + 1];
    let first_non_space_x = (warn_x.saturating_sub(6)..79)
        .find(|&x| {
            let sym = buf.cell((x, (warn_row_idx + 1) as u16)).unwrap().symbol();
            sym != " " && sym != "│"
        })
        .expect("continuation content");
    assert_eq!(
        first_non_space_x, body_x,
        "wrapped Activity continuation row must align at gutter indent 12:\n{cont_row:?}"
    );

    // Indented `fix:` subline must attach immediately below the wrapped warning (no blank line)
    // and align at indent 12 (`body_x`), whereas the next entry (`12:36 ERR`) has a blank row before it.
    let fix_row_idx = rows
        .iter()
        .position(|r| r.contains("fix: run hogman service install"))
        .expect("fix subline row");
    let fix_byte = rows[fix_row_idx].find("fix:").expect("fix col");
    let fix_x = rows[fix_row_idx][..fix_byte].chars().count() as u16;
    assert_eq!(fix_x, body_x, "fix subline must align at indent 12");
    let prev_before_fix = rows[fix_row_idx - 1].trim();
    assert!(
        !prev_before_fix.ends_with("││") && prev_before_fix.contains("pane"),
        "fix subline must stay attached without blank line; prev row: {:?}",
        rows[fix_row_idx - 1]
    );
    let err_row_idx = rows
        .iter()
        .position(|r| r.contains("12:36 ERR"))
        .expect("err row");
    let blank_between = &rows[err_row_idx - 1];
    let right_slice: String = blank_between.chars().skip(usize::from(warn_x)).collect();
    assert!(
        right_slice.trim_end_matches('│').trim().is_empty(),
        "expected blank separator row between distinct Activity entries, got: {blank_between:?}"
    );
}

#[test]
fn mud_messages_stream_local_dm_echo_pen_unread_badges_and_shout_alert() {
    let theme = Theme::amber();
    let mut state = sample_multi_pen_state();
    // Ensure pen-a and pen-b start with 0 messages seen.
    assert_eq!(state.active_pen.as_deref(), Some("pen-a"));
    assert_eq!(state.right_tab, RightTab::Details);
    assert_eq!(state.unread_messages_for_pen("pen-a"), 0);
    assert_eq!(state.unread_messages_for_pen("pen-b"), 0);

    // 1. Arrive 1 incoming DM + 1 shout on `pen-b`, plus a local sent DM echo on `pen-a`!
    let mut next_snap = state.snapshot.clone();
    next_snap.sent_dms_by_pen.insert(
        "pen-a".to_owned(),
        vec![crate::state::SentDmEntry {
            msg_id_hex: "aa".repeat(16),
            recipient: "bob".to_owned(),
            sent_at_unix: 1_700_000_250,
            body_text: "Checking backup now".to_owned(),
            delivered_devices: 1,
        }],
    );
    next_snap.dashboard.pens[1].inbox_messages = vec![
        AdminInboxMessageView {
            kind_label: "pinned_shout".to_owned(),
            sender_handle: "alice".to_owned(),
            sender_pubkey_hex: "aa".repeat(32),
            msg_id_hex: "01".repeat(16),
            sent_at_unix: 1_700_000_100,
            shout_seq: Some(7),
            body_text: "Pinned pen-b update".to_owned(),
            pinned: true,
        },
        AdminInboxMessageView {
            kind_label: "direct_text".to_owned(),
            sender_handle: "bob".to_owned(),
            sender_pubkey_hex: "bb".repeat(32),
            msg_id_hex: "02".repeat(16),
            sent_at_unix: 1_700_000_200,
            shout_seq: None,
            body_text: "Hello from bob".to_owned(),
            pinned: false,
        },
    ];
    state.apply_snapshot(next_snap);

    // Local sent DM on pen-a MUST NOT count as unread!
    assert_eq!(state.unread_messages_for_pen("pen-a"), 0);
    // pen-b has 2 unread items (1 shout + 1 DM), top bar shows [SHOUT], and toast fires!
    assert_eq!(state.unread_messages_for_pen("pen-b"), 2);
    assert!(state.any_unread_shout());
    assert!(
        state
            .toast
            .as_ref()
            .is_some_and(|(_, msg, _)| msg.contains("SHOUT @alice (pen-b): Pinned pen-b update")),
        "expected SHOUT toast on arrival, got: {:?}",
        state.toast
    );

    let rows_a = buffer_rows(&render_to_terminal(120, 32, &state, &theme));
    assert!(
        rows_a[0].contains("[SHOUT]"),
        "top bar must show [SHOUT] badge: {:?}",
        rows_a[0]
    );
    assert!(
        rows_a
            .iter()
            .any(|r| r.contains("pen-b") && r.contains("●2")),
        "[1] Pens must display ●2 unread badge for pen-b:\n{}",
        rows_a.join("\n")
    );

    // 2. Switching to pen-b while still on Details MUST NOT clear pen-b's unread badge!
    assert!(state.select_pen("pen-b"));
    assert_eq!(state.right_tab, RightTab::Details);
    assert_eq!(state.unread_messages_for_pen("pen-b"), 2);
    assert_eq!(state.active_pen_unread_messages(), 2);
    let rendered_details_b = buffer_text(&render_to_terminal(120, 32, &state, &theme));
    assert!(
        rendered_details_b.contains("Messages(2)"),
        "Messages(2) tab must remain highlighted until opened"
    );

    // Switching back to pen-a STILL preserves pen-b's unread count.
    assert!(state.select_pen("pen-a"));
    assert_eq!(state.unread_messages_for_pen("pen-b"), 2);

    // 3. Open Messages on pen-a -> shows local `DM ->   You to @bob: Checking backup now`!
    state.toast = None; // Clear bottom shout toast so we inspect pen-a's Messages stream cleanly.
    state.set_right_tab(RightTab::Messages);
    let rendered_msg_a = buffer_text(&render_to_terminal(120, 32, &state, &theme));
    assert!(
        rendered_msg_a.contains("DM ->   You to @bob: Checking backup now"),
        "expected local sent DM echo in pen-a Messages:\n{rendered_msg_a}"
    );
    // pen-b is NOT selected, so its messages must NOT leak into pen-a (selected pen only!).
    assert!(!rendered_msg_a.contains("Pinned pen-b update"));
    assert_eq!(state.unread_messages_for_pen("pen-b"), 2);

    // 4. Switch to pen-b while on Messages -> clears pen-b's unread count & [SHOUT] badge!
    assert!(state.select_pen("pen-b"));
    assert_eq!(state.unread_messages_for_pen("pen-b"), 0);
    assert!(!state.any_unread_shout());

    // Add a local sent DM echo, sealed secret, and agent result to pen-b in chronological order.
    state.snapshot.sent_dms_by_pen.insert(
        "pen-b".to_owned(),
        vec![crate::state::SentDmEntry {
            msg_id_hex: "cc".repeat(16),
            recipient: "bob".to_owned(),
            sent_at_unix: 1_700_000_250,
            body_text: "Reply from me".to_owned(),
            delivered_devices: 1,
        }],
    );
    state.snapshot.dashboard.pens[1].sealed_secrets = vec![AdminSealedSecretView {
        msg_id_hex: "deadbeef".repeat(4),
        sender_handle: "bob".to_owned(),
        sender_pubkey_hex: "bb".repeat(32),
        sent_at_unix: Some(1_700_000_280),
        expires_at_unix: crate::ops::unix_now_secs() + 3 * 86_400,
        size_bytes: Some(1024),
    }];
    state.config.show_agent_results = true;
    state.snapshot.dashboard.pens[1].agent_results = vec![AdminAgentResultView {
        msg_id_hex: "cafebabe".repeat(4),
        sender_handle: "carol".to_owned(),
        sender_pubkey_hex: "dd".repeat(32),
        sent_at_unix: 1_700_000_320,
        size_bytes: 256,
    }];

    let rows_b = buffer_rows(&render_to_terminal(120, 36, &state, &theme));
    let full_b = rows_b.join("\n");
    assert!(!rows_b[0].contains("[SHOUT]"));
    let y_pin = rows_b
        .iter()
        .position(|r| r.contains("[PIN #7] @alice: Pinned pen-b update"))
        .expect("pinned header");
    let y_rule = y_pin + 1;
    assert!(
        rows_b[y_rule].contains("────────"),
        "rule must sit immediately below pin; row {y_rule}: {:?}",
        rows_b[y_rule]
    );

    let y_shout = rows_b
        .iter()
        .position(|r| r.contains("SHOUT   @alice: Pinned pen-b update"))
        .expect("SHOUT stream row");
    let y_dm_in = rows_b
        .iter()
        .position(|r| r.contains("DM <-   @bob: Hello from bob"))
        .expect("DM <- row");
    let y_dm_out = rows_b
        .iter()
        .position(|r| r.contains("DM ->   You to @bob: Reply from me"))
        .expect("DM -> row");
    let y_sec = rows_b
        .iter()
        .position(|r| r.contains("[SECRET deadbeef]"))
        .expect("SECRET row");
    let y_agent = rows_b
        .iter()
        .position(|r| r.contains("[AGENT cafebabe]"))
        .expect("AGENT row");
    assert!(
        y_pin < y_rule
            && y_rule < y_shout
            && y_shout < y_dm_in
            && y_dm_in < y_dm_out
            && y_dm_out < y_sec
            && y_sec < y_agent,
        "MUD stream must be chronological newest-at-bottom below anchored pin:\n{full_b}"
    );

    // 5. Scroll-up pause & bottom-pinned auto-follow on Messages tab!
    let pen_b = &mut state.snapshot.dashboard.pens[1];
    for i in 0..25 {
        pen_b.inbox_messages.push(AdminInboxMessageView {
            kind_label: "direct_text".to_owned(),
            sender_handle: "bob".to_owned(),
            sender_pubkey_hex: "bb".repeat(32),
            msg_id_hex: format!("{i:032x}"),
            sent_at_unix: 1_700_001_000 + i,
            shout_seq: None,
            body_text: format!("stream-history-msg-{i:02}"),
            pinned: false,
        });
    }
    let (term_bottom, out_bottom) = render_with_output_to_terminal(100, 24, &state, &theme);
    assert!(out_bottom.right_max_scroll > 0);
    state.record_right_max_scroll(out_bottom.right_max_scroll);
    let bottom_text = buffer_text(&term_bottom);
    assert!(bottom_text.contains("stream-history-msg-24"));
    assert!(bottom_text.contains("[PIN #7] @alice: Pinned pen-b update"));
    assert!(bottom_text.contains("↑↓"), "expected scroll indicator");

    // Scroll up with Shift+K -> pauses auto-follow with `[PAUSED · ↓ new]`.
    let now = Instant::now();
    let _ = press(&mut state, KeyCode::Char('K'), now);
    assert!(state.right_scroll_paused[RightTab::Messages.index()]);
    let paused_text = buffer_text(&render_to_terminal(100, 24, &state, &theme));
    assert!(paused_text.contains("[PAUSED · ↓ new]"));

    // Scroll back down to bottom -> resumes auto-follow!
    let _ = press(&mut state, KeyCode::Char('J'), now);
    assert!(!state.right_scroll_paused[RightTab::Messages.index()]);
    assert_eq!(state.right_scroll[RightTab::Messages.index()], 0);
}

#[test]
fn kv_line_hanging_indent_details_polish_and_arrow_tab_navigation() {
    use ratatui::style::Modifier;

    let theme = Theme::amber();
    let now = Instant::now();

    // 1. kv_line ALWAYS guarantees >= 1 trailing space between label and value even for >=14-char labels.
    let kv = kv_line("Pending buffer:", "2 / 10", theme.base(), &theme);
    let kv_str: String = kv.spans.iter().map(|s| s.content.as_ref()).collect();
    assert_eq!(kv_str, "Pending buffer: 2 / 10");

    // 2. wrap_line_with_hanging_indent indents continuation rows, clamps width-indent >= 16, and falls back < 28.
    let long_kv = kv_line(
        "Authority:",
        "seq 12 · owner epoch 1 · GMK epoch 2 with extra wrapped detail",
        theme.base(),
        &theme,
    );
    let wrapped44 = wrap_line_with_hanging_indent(long_kv.clone(), 44, 15);
    assert!(wrapped44.len() >= 2);
    let row1_str: String = wrapped44[1]
        .spans
        .iter()
        .map(|s| s.content.as_ref())
        .collect();
    assert!(
        row1_str.starts_with(&" ".repeat(15)),
        "expected 15-col hanging indent at width 44, got: {row1_str:?}"
    );
    let wrapped24 = wrap_line_with_hanging_indent(long_kv, 24, 15);
    let narrow_row1: String = wrapped24[1]
        .spans
        .iter()
        .map(|s| s.content.as_ref())
        .collect();
    assert!(
        !narrow_row1.starts_with("   "),
        "expected fallback indent 0 when width < 28, got: {narrow_row1:?}"
    );

    // 3. abbreviate_hex formats 64-hex and 32-hex identifiers cleanly.
    assert_eq!(
        abbreviate_hex("8b0678a900112233445566778892847b", 8, 5),
        "8b0678a9…2847b"
    );

    // 4. Details tab: unified Daemon row (no `Hostd: not installed`), humanized Authority,
    //    abbreviated Ed25519 Pub, no (B1)/D-109 jargon.
    let mut state = sample_populated_state();
    let details_pen = buffer_text(&render_to_terminal(120, 32, &state, &theme));
    assert!(details_pen.contains("Daemon:"));
    assert!(
        !details_pen.contains("Hostd:"),
        "unified daemon Pen Overview must omit Hostd row when no legacy unit is present:\n{details_pen}"
    );
    assert!(details_pen.contains("seq 12 · owner epoch 1 · GMK epoch 2"));
    assert!(details_pen.contains("←/→:tabs"));

    // Legacy installed/running ServiceKind::Hostd surfaces an explicit warning row in Pen Overview.
    let mut legacy_state = sample_populated_state();
    legacy_state.snapshot.services.legacy_hostd =
        Some(sample_service(ServiceKind::Hostd, true, Some(1011)));
    let details_legacy = buffer_text(&render_to_terminal(120, 32, &legacy_state, &theme));
    assert!(
        details_legacy.contains("Legacy Hostd:") && details_legacy.contains("legacy running"),
        "legacy running ServiceKind::Hostd must surface a clear warning in Pen Overview:\n{details_legacy}"
    );

    state.focus = FocusPanel::Members;
    let _ = press(&mut state, KeyCode::Enter, now); // expand @alice
    let _ = press(&mut state, KeyCode::Char('j'), now); // select laptop
    let details_dev = buffer_text(&render_to_terminal(120, 32, &state, &theme));
    assert!(details_dev.contains("aaaaaaaa…aaaaaaaa"));
    assert!(!details_dev.contains(&"aa".repeat(32)));

    state.active_door = Some(sample_door_view(vec![sample_knock("k1", "654-321", false)]));
    state
        .queued_door_knocks
        .push_back(sample_knock("k1", "654-321", false));
    state.focus = FocusPanel::DoorsRequests;
    state.sync_all_panel_selections();
    let _ = press(&mut state, KeyCode::Char('j'), now);
    let details_req = buffer_text(&render_to_terminal(120, 32, &state, &theme));
    assert!(details_req.contains("hidden in passive view"));
    assert!(!details_req.contains("(B1)"));
    assert!(!details_req.contains("D-109"));

    // 5. Inactive panel selection highlight spans full row cleanly (amber bg + NO_COLOR underline).
    state.focus = FocusPanel::Members;
    let term_amber = render_to_terminal(120, 32, &state, &theme);
    let rows_amber = buffer_rows(&term_amber);
    let pen_row_y = rows_amber
        .iter()
        .position(|r| r.contains(">") && r.contains("homepen") && r.contains("[active]"))
        .expect("inactive selected pen row");
    let active_byte = rows_amber[pen_row_y].find("[active]").expect("[active]");
    let active_x = rows_amber[pen_row_y][..active_byte].chars().count() as u16;
    assert_eq!(
        term_amber
            .backend()
            .buffer()
            .cell((active_x, pen_row_y as u16))
            .unwrap()
            .bg,
        theme.banner_bg,
        "inactive-selected status badge must carry banner_bg"
    );

    let mono = Theme::monochrome();
    let term_mono = render_to_terminal(120, 32, &state, &mono);
    assert!(
        term_mono
            .backend()
            .buffer()
            .cell((active_x, pen_row_y as u16))
            .unwrap()
            .modifier
            .contains(Modifier::UNDERLINED),
        "NO_COLOR inactive-selected status badge must carry UNDERLINED"
    );

    // 6. Left/Right arrows switch right tabs in normal mode (guarded against Ctrl/Alt) and
    //    do NOT interfere with modals!
    assert_eq!(state.right_tab, RightTab::Details);
    let _ = press(&mut state, KeyCode::Right, now);
    assert_eq!(state.right_tab, RightTab::Messages);
    let _ = press(&mut state, KeyCode::Right, now);
    assert_eq!(state.right_tab, RightTab::Activity);
    let _ = press(&mut state, KeyCode::Left, now);
    assert_eq!(state.right_tab, RightTab::Messages);
    // Ctrl+Right / Alt+Right do NOT switch tabs.
    let _ = handle_key_event_at(
        &mut state,
        KeyCode::Right,
        KeyModifiers::CONTROL,
        KeyEventKind::Press,
        now,
    );
    assert_eq!(state.right_tab, RightTab::Messages);
    let _ = handle_key_event_at(
        &mut state,
        KeyCode::Left,
        KeyModifiers::ALT,
        KeyEventKind::Press,
        now,
    );
    assert_eq!(state.right_tab, RightTab::Messages);

    // When ComposeMessage modal is open, Left/Right moves cursor inside input without changing tab!
    let _ = press(&mut state, KeyCode::Char('s'), now);
    assert!(matches!(
        state.modal,
        Some(ModalState::ComposeMessage { .. })
    ));
    type_str(&mut state, "ab", now);
    let _ = press(&mut state, KeyCode::Left, now);
    assert_eq!(state.right_tab, RightTab::Messages);
    if let Some(ModalState::ComposeMessage { ref body, .. }) = state.modal {
        assert_eq!(body.cursor, 1, "Left arrow must move input cursor in modal");
    }
    let _ = press(&mut state, KeyCode::Esc, now);

    // When OpenDoorConfig modal is open, Right arrow advances TTL preset without changing tab!
    state.active_door = None;
    let _ = press(&mut state, KeyCode::Char('o'), now);
    assert!(matches!(
        state.modal,
        Some(ModalState::OpenDoorConfig {
            ttl_preset: DoorTtlPreset::OneHour,
            ..
        })
    ));
    let _ = press(&mut state, KeyCode::Right, now);
    assert_eq!(state.right_tab, RightTab::Messages);
    assert!(matches!(
        state.modal,
        Some(ModalState::OpenDoorConfig {
            ttl_preset: DoorTtlPreset::TwentyFourHours,
            ..
        })
    ));
}

#[test]
fn members_panel_grouped_dropdown_badges_and_actions() {
    let now = Instant::now();
    let theme = Theme::amber();
    let mut state = sample_populated_state();
    state.focus = FocusPanel::Members;

    // Default state: grouped by member, collapsed by default, zero [DEV] or [SRV] tags!
    let collapsed_text = buffer_text(&render_to_terminal(120, 32, &state, &theme));
    assert!(collapsed_text.contains("[2] Members"));
    assert!(collapsed_text.contains("▸ @alice"));
    assert!(collapsed_text.contains("(2)"));
    assert!(collapsed_text.contains("▸ @bob"));
    assert!(collapsed_text.contains("▸ @carol"));
    assert!(!collapsed_text.contains("[DEV]"));
    assert!(!collapsed_text.contains("[SRV]"));
    assert!(collapsed_text.contains("Member · @alice · OWNER · YOU"));
    assert_eq!(state.member_panel_rows().len(), 3);

    // Expanding @alice via Enter shows indented devices with [HOST] only on hosting devices.
    let _ = press(&mut state, KeyCode::Enter, now);
    assert!(state.is_member_expanded("alice"));
    assert_eq!(state.member_panel_rows().len(), 5);
    let expanded_rows = buffer_rows(&render_to_terminal(120, 32, &state, &theme));
    assert!(
        expanded_rows.iter().any(|r| r.contains("▾ @alice")),
        "expected expanded @alice caret:\n{}",
        expanded_rows.join("\n")
    );
    assert!(
        expanded_rows
            .iter()
            .any(|r| r.contains("laptop*") && r.contains("[HOST]")),
        "expected hosting device laptop* with [HOST]:\n{}",
        expanded_rows.join("\n")
    );
    assert!(
        expanded_rows
            .iter()
            .any(|r| r.contains("owner-ipad") && !r.contains("[HOST]") && !r.contains("[DEV]")),
        "expected non-host device owner-ipad without [HOST]/[DEV]:\n{}",
        expanded_rows.join("\n")
    );

    // Selecting child device `owner-ipad` shows Device Inspector, and Space collapses back to @alice.
    let _ = press(&mut state, KeyCode::Char('j'), now); // laptop*
    let _ = press(&mut state, KeyCode::Char('j'), now); // owner-ipad
    let dev_details = buffer_text(&render_to_terminal(120, 32, &state, &theme));
    assert!(dev_details.contains("Device Inspector · @alice / owner-ipad"));
    assert!(dev_details.contains("device"));
    assert!(!dev_details.contains("[DEV]"));

    let _ = press(&mut state, KeyCode::Char(' '), now);
    assert!(!state.is_member_expanded("alice"));
    assert_eq!(
        state
            .panel_state(FocusPanel::Members)
            .selected_key
            .as_deref(),
        Some("member:alice")
    );

    // Space also toggles expansion on a member row; switching pens resets expanded state.
    let _ = press(&mut state, KeyCode::Char(' '), now);
    assert!(state.is_member_expanded("alice"));
    state.reset_child_panels();
    assert!(!state.is_member_expanded("alice"));
}

#[test]
fn cc04_shutdown_drops_ev_rx_and_restores_before_joining_full_channel_reader() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::mpsc;

    // 1. Fill a 64-slot channel completely and park a reader thread inside `blocking_send(65)`.
    let (ev_tx, ev_rx) = mpsc::channel::<u8>(64);
    for i in 0..64u8 {
        ev_tx.try_send(i).expect("fill 64-item channel");
    }
    let stop_flag = Arc::new(AtomicBool::new(false));
    let reader_entered_send = Arc::new(AtomicBool::new(false));
    let restore_called = Arc::new(AtomicBool::new(false));
    let restore_called_for_reader = Arc::clone(&restore_called);
    let entered_for_reader = Arc::clone(&reader_entered_send);

    let reader_handle = std::thread::spawn(move || {
        entered_for_reader.store(true, Ordering::Release);
        // Blocks until `ev_rx` is dropped; MUST return `Err` without deadlocking shutdown.
        let res = ev_tx.blocking_send(65);
        assert!(
            res.is_err(),
            "blocking_send must fail once ev_rx is dropped"
        );
        // Wait briefly for `restore_terminal` so we also prove restore runs BEFORE join() blocks.
        let deadline = Instant::now() + Duration::from_secs(2);
        while !restore_called_for_reader.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(
            restore_called_for_reader.load(Ordering::Acquire),
            "terminal restore must execute before reader_handle.join() waits on reader exit"
        );
    });

    let wait_start = Instant::now();
    while !reader_entered_send.load(Ordering::Acquire) {
        assert!(
            wait_start.elapsed() < Duration::from_secs(2),
            "reader thread failed to start"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    // Give the reader thread a moment to block inside `blocking_send`.
    std::thread::sleep(Duration::from_millis(10));

    let started = Instant::now();
    stop_input_reader_and_restore(&stop_flag, ev_rx, reader_handle, || {
        restore_called.store(true, Ordering::Release);
    });
    assert!(stop_flag.load(Ordering::Relaxed));
    assert!(restore_called.load(Ordering::Acquire));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "shutdown must not deadlock on a full 64-item event channel"
    );
}

#[test]
fn t404_windows_rapid_burst_paste_guard_blocks_confirm_bypass_and_allows_human_typing() {
    let t0 = Instant::now();
    let mut state = sample_populated_state();
    let mut guard = RapidBurstPasteGuard::default();

    let open_kick = |state: &mut TuiState, at: Instant| {
        state.open_modal_at(
            ModalState::KickDevice {
                pen_slug: "homepen".to_owned(),
                handle: "carol".to_owned(),
                device_name: "carol-phone".to_owned(),
                device_pubkey_hex: "dd".repeat(32),
                fingerprint: "DDDD-DDDD-DDDD-DDDD".to_owned(),
                is_host: false,
                is_owner_handle: false,
                require_exact_kick: false,
                input: ModalInput::default(),
                error: None,
            },
            at,
        );
    };

    // 1. After 500ms debounce expires, a rapid 2-key `"y\n"` clipboard paste MUST be blocked
    //    and clear the pasted character so confirmation cannot be bypassed!
    open_kick(&mut state, t0);
    let t_paste = t0 + CONFIRM_ENTER_DEBOUNCE + Duration::from_millis(100);
    assert_eq!(
        handle_key_event_with_burst_guard_at(
            &mut state,
            &mut guard,
            KeyCode::Char('y'),
            KeyModifiers::NONE,
            KeyEventKind::Press,
            t_paste,
        ),
        KeyAction::None
    );
    assert_eq!(
        handle_key_event_with_burst_guard_at(
            &mut state,
            &mut guard,
            KeyCode::Enter,
            KeyModifiers::NONE,
            KeyEventKind::Press,
            t_paste + Duration::from_millis(2),
        ),
        KeyAction::None,
        "rapid pasted Enter after 'y' must be blocked"
    );
    assert!(state.modal.is_some());
    if let Some(ModalState::KickDevice {
        ref input,
        ref error,
        ..
    }) = state.modal
    {
        assert!(
            input.text.is_empty(),
            "burst guard must wipe pasted input: {:?}",
            input.text
        );
        assert!(
            error
                .as_deref()
                .is_some_and(|e| e.contains("Paste disabled during confirmation")),
            "expected N3 confirmation paste error, got {error:?}"
        );
    }

    // 2. Multi-character rapid paste `"KICK\n"` (1ms spacing) after cooldown expires MUST be
    //    blocked, wipe input, drop trailing chars/Enter, and log only once for the burst.
    let warn_count_before = state
        .log_lines
        .iter()
        .filter(|l| l.text.contains("Paste disabled during confirmation"))
        .count();
    let t_burst = t_paste + RAPID_BURST_COOLDOWN + Duration::from_millis(50);
    for (idx, code) in [
        KeyCode::Char('K'),
        KeyCode::Char('I'),
        KeyCode::Char('C'),
        KeyCode::Char('K'),
        KeyCode::Enter,
    ]
    .into_iter()
    .enumerate()
    {
        let act = handle_key_event_with_burst_guard_at(
            &mut state,
            &mut guard,
            code,
            KeyModifiers::NONE,
            KeyEventKind::Press,
            t_burst + Duration::from_millis(idx as u64),
        );
        assert_eq!(act, KeyAction::None);
    }
    assert!(state.modal.is_some());
    if let Some(ModalState::KickDevice { ref input, .. }) = state.modal {
        assert!(
            input.text.is_empty(),
            "multi-char rapid paste must wipe confirmation input"
        );
    }
    let warn_count_after = state
        .log_lines
        .iter()
        .filter(|l| l.text.contains("Paste disabled during confirmation"))
        .count();
    assert!(
        warn_count_after <= warn_count_before + 1,
        "burst must not spam Activity log per character"
    );

    // 3. Deliberate human typing after cooldown succeeds cleanly (even with KeyEventKind::Release
    //    events interleaved, as Windows crossterm emits on every keystroke).
    let t_human = t_burst + RAPID_BURST_COOLDOWN + Duration::from_millis(100);
    let step = RAPID_BURST_KEY_GAP + Duration::from_millis(40);
    for (idx, ch) in "KICK".chars().enumerate() {
        let press_at = t_human + step * (idx as u32);
        assert_eq!(
            handle_key_event_with_burst_guard_at(
                &mut state,
                &mut guard,
                KeyCode::Char(ch),
                KeyModifiers::NONE,
                KeyEventKind::Press,
                press_at,
            ),
            KeyAction::None
        );
        // Interleaved Windows Release event 5ms later must NOT perturb burst timing!
        assert_eq!(
            handle_key_event_with_burst_guard_at(
                &mut state,
                &mut guard,
                KeyCode::Char(ch),
                KeyModifiers::NONE,
                KeyEventKind::Release,
                press_at + Duration::from_millis(5),
            ),
            KeyAction::None
        );
    }
    let enter_at = t_human + step * 4 + RAPID_BURST_ENTER_GAP + Duration::from_millis(40);
    assert_eq!(
        handle_key_event_with_burst_guard_at(
            &mut state,
            &mut guard,
            KeyCode::Enter,
            KeyModifiers::NONE,
            KeyEventKind::Press,
            enter_at,
        ),
        KeyAction::KickDevice {
            pen_slug: "homepen".to_owned(),
            device_pubkey_hex: "dd".repeat(32),
            target_summary: "@carol / carol-phone".to_owned(),
        }
    );

    // 4. Esc always closes a confirmation modal cleanly even during an active burst cooldown.
    open_kick(&mut state, enter_at + Duration::from_millis(100));
    let t_esc = enter_at + Duration::from_millis(700);
    let _ = handle_key_event_with_burst_guard_at(
        &mut state,
        &mut guard,
        KeyCode::Char('y'),
        KeyModifiers::NONE,
        KeyEventKind::Press,
        t_esc,
    );
    let _ = handle_key_event_with_burst_guard_at(
        &mut state,
        &mut guard,
        KeyCode::Enter,
        KeyModifiers::NONE,
        KeyEventKind::Press,
        t_esc + Duration::from_millis(1),
    );
    assert!(state.modal.is_some());
    let _ = handle_key_event_with_burst_guard_at(
        &mut state,
        &mut guard,
        KeyCode::Esc,
        KeyModifiers::NONE,
        KeyEventKind::Press,
        t_esc + Duration::from_millis(2),
    );
    assert!(state.modal.is_none());
}

#[test]
fn t6_04_probe_service_health_skips_retired_hostd_polling_unless_legacy_unit_exists() {
    use std::sync::Mutex;

    use super::state::probe_service_health;
    use crate::service::{CmdOutput, CommandRunner, ServiceEnv, ServicePlatform};

    struct RecordingRunner {
        calls: Mutex<Vec<(String, Vec<String>)>>,
        hostd_running: bool,
    }

    impl CommandRunner for RecordingRunner {
        fn run(&self, program: &str, args: &[String]) -> std::io::Result<CmdOutput> {
            self.calls
                .lock()
                .unwrap()
                .push((program.to_owned(), args.to_vec()));
            let joined = args.join(" ");
            if joined.contains(crate::service::launchd::launchd_label(ServiceKind::Daemon)) {
                Ok(CmdOutput {
                    success: true,
                    exit_code: Some(0),
                    stdout: "state = running\npid = 4242\n".to_owned(),
                    stderr: String::new(),
                })
            } else if joined.contains(crate::service::launchd::launchd_label(ServiceKind::Hostd))
                && self.hostd_running
            {
                Ok(CmdOutput {
                    success: true,
                    exit_code: Some(0),
                    stdout: "state = running\npid = 5151\n".to_owned(),
                    stderr: String::new(),
                })
            } else {
                Ok(CmdOutput {
                    success: false,
                    exit_code: Some(113),
                    stdout: String::new(),
                    stderr: "Could not find service".to_owned(),
                })
            }
        }
    }

    let tmp = std::env::temp_dir().join(format!(
        "hm-tui-t6-04-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let agents_dir = tmp.join("LaunchAgents");
    std::fs::create_dir_all(&agents_dir).unwrap();
    std::fs::write(
        agents_dir.join(format!(
            "{}.plist",
            crate::service::launchd::launchd_label(ServiceKind::Daemon)
        )),
        b"<plist/>",
    )
    .unwrap();

    let env = ServiceEnv {
        platform: ServicePlatform::Launchd,
        home_dir: Some(tmp.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: tmp.join("state"),
        service_dir_override: Some(agents_dir.clone()),
        uid: Some(501),
    };

    // 1. Periodic refresh on a normal unified-daemon workstation MUST NOT invoke launchctl for
    //    retired ServiceKind::Hostd and must return legacy_hostd=None with zero warnings.
    let clean_runner = RecordingRunner {
        calls: Mutex::new(Vec::new()),
        hostd_running: false,
    };
    let (clean_summary, clean_warnings) = probe_service_health(&env, &clean_runner, false);
    assert!(clean_summary.daemon.as_ref().is_some_and(|d| d.running));
    assert!(clean_summary.legacy_hostd.is_none());
    assert!(clean_warnings.is_empty(), "{clean_warnings:?}");
    let clean_calls = clean_runner.calls.lock().unwrap();
    assert_eq!(
        clean_calls.len(),
        1,
        "expected only daemon check: {clean_calls:?}"
    );
    assert!(clean_calls[0].1.iter().any(|a| a.contains("daemon")));
    assert!(
        !clean_calls
            .iter()
            .any(|(_, a)| a.iter().any(|x| x.contains("hostd")))
    );

    // 2. When a legacy per-user hostd plist is installed on disk, probe_service_health detects it
    //    and emits a clear migration warning matching `hogman doctor`.
    std::fs::write(
        agents_dir.join(format!(
            "{}.plist",
            crate::service::launchd::launchd_label(ServiceKind::Hostd)
        )),
        b"<plist/>",
    )
    .unwrap();
    let legacy_runner = RecordingRunner {
        calls: Mutex::new(Vec::new()),
        hostd_running: true,
    };
    let (legacy_summary, legacy_warnings) = probe_service_health(&env, &legacy_runner, false);
    assert!(
        legacy_summary
            .legacy_hostd
            .as_ref()
            .is_some_and(|h| h.installed && h.running && h.pid == Some(5151))
    );
    assert_eq!(legacy_warnings.len(), 1, "{legacy_warnings:?}");
    assert!(
        legacy_warnings[0].contains("legacy per-user") && legacy_warnings[0].contains("unified"),
        "{legacy_warnings:?}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

// ---------------------------------------------------------------------------
// Step 3: vt100.json Preferences, Themes, Timezone/Format, Bell, & `O` Open
// ---------------------------------------------------------------------------

#[test]
fn step3_terminal_theme_emits_no_rgb_and_preserves_visible_selections_across_workspace() {
    let terminal_theme = Theme::from_preset(Vt100ThemePreset::Terminal);
    let mut state = sample_populated_state();
    state.active_door = Some(sample_door_view(Vec::new()));
    let now = Instant::now();

    for modal in [
        None,
        Some(ModalState::Help),
        Some(ModalState::OpenDoorLive {
            pen_slug: "homepen".to_owned(),
        }),
    ] {
        state.modal = modal;
        let (term, _) = render_with_output_to_terminal_at(120, 36, &state, &terminal_theme, now);
        let buf = term.backend().buffer();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                let cell = &buf[(x, y)];
                assert!(
                    !matches!(cell.fg, Color::Rgb(..)),
                    "terminal theme emitted Rgb fg {:?} at ({x},{y})",
                    cell.fg
                );
                assert!(
                    !matches!(cell.bg, Color::Rgb(..)),
                    "terminal theme emitted Rgb bg {:?} at ({x},{y})",
                    cell.bg
                );
            }
        }
    }

    // Green and white presets render cleanly without panics or control bytes.
    state.modal = None;
    for preset in [Vt100ThemePreset::Green, Vt100ThemePreset::White] {
        let th = Theme::from_preset(preset);
        let text = buffer_text(&render_to_terminal(120, 32, &state, &th));
        assert!(text.contains("homepen"));
        assert!(!text.contains('\x1b'));
        assert!(!text.contains('\x07'));
    }
}

#[test]
fn vt100_color_capability_downgrade_emits_zero_rgb_in_color256_and_zero_indexed_in_basic16() {
    use crate::tui::theme::{ColorCapability, detect_color_capability_from};

    let mut state = sample_populated_state();
    state.active_door = Some(sample_door_view(Vec::new()));
    let now = Instant::now();

    // Pre-macOS 26 Apple Terminal.app -> Color256: zero Color::Rgb in every rendered cell and OSC 8 link.
    let pre_macos26_cap = detect_color_capability_from(
        None,
        Some("Apple_Terminal"),
        None,
        Some("xterm-256color"),
    );
    assert_eq!(pre_macos26_cap, ColorCapability::Color256);

    for preset in [
        Vt100ThemePreset::Amber,
        Vt100ThemePreset::Green,
        Vt100ThemePreset::White,
        Vt100ThemePreset::Terminal,
    ] {
        let th = Theme::for_capability(preset, pre_macos26_cap);
        for modal in [
            None,
            Some(ModalState::Help),
            Some(ModalState::OpenDoorLive {
                pen_slug: "homepen".to_owned(),
            }),
        ] {
            state.modal = modal;
            let (term, out) = render_with_output_to_terminal_at(120, 36, &state, &th, now);
            let buf = term.backend().buffer();
            for y in 0..buf.area.height {
                for x in 0..buf.area.width {
                    let cell = &buf[(x, y)];
                    assert!(
                        !matches!(cell.fg, Color::Rgb(..)),
                        "preset {preset:?} Color256 emitted Rgb fg {:?} at ({x},{y})",
                        cell.fg
                    );
                    assert!(
                        !matches!(cell.bg, Color::Rgb(..)),
                        "preset {preset:?} Color256 emitted Rgb bg {:?} at ({x},{y})",
                        cell.bg
                    );
                }
            }
            for link in &out.links {
                assert!(!matches!(link.style.fg, Some(Color::Rgb(..))));
                assert!(!matches!(link.style.bg, Some(Color::Rgb(..))));
            }
        }
    }

    // Basic16 (e.g. TERM=vt100) -> Theme::terminal(): zero Color::Rgb AND zero Color::Indexed.
    let basic_cap = detect_color_capability_from(None, None, None, Some("vt100"));
    assert_eq!(basic_cap, ColorCapability::Basic16);
    let basic_theme = Theme::for_capability(Vt100ThemePreset::Amber, basic_cap);
    state.modal = None;
    let (basic_term, basic_out) =
        render_with_output_to_terminal_at(120, 36, &state, &basic_theme, now);
    let basic_buf = basic_term.backend().buffer();
    for y in 0..basic_buf.area.height {
        for x in 0..basic_buf.area.width {
            let cell = &basic_buf[(x, y)];
            assert!(!matches!(cell.fg, Color::Rgb(..) | Color::Indexed(..)));
            assert!(!matches!(cell.bg, Color::Rgb(..) | Color::Indexed(..)));
        }
    }
    for link in &basic_out.links {
        assert!(!matches!(
            link.style.fg,
            Some(Color::Rgb(..) | Color::Indexed(..))
        ));
        assert!(!matches!(
            link.style.bg,
            Some(Color::Rgb(..) | Color::Indexed(..))
        ));
    }
}

#[test]
fn step3_timezone_and_time_format_formatting_and_rendering() {
    // 2023-11-14T22:13:20Z -> UTC 22:13 (10:13 PM)
    let ts_evening = 1_700_000_000i64;
    let utc = jiff::tz::TimeZone::UTC;
    assert_eq!(
        format_unix_time_in_tz(ts_evening, &utc, Vt100TimeFormat::H24),
        "22:13"
    );
    assert_eq!(
        format_unix_time_in_tz(ts_evening, &utc, Vt100TimeFormat::H12),
        "10:13 PM"
    );

    // Midnight (00:05 UTC) and noon (12:00 UTC) edge cases.
    let ts_midnight = 1_700_006_700i64; // 2023-11-15T00:05:00Z
    assert_eq!(
        format_unix_time_in_tz(ts_midnight, &utc, Vt100TimeFormat::H24),
        "00:05"
    );
    assert_eq!(
        format_unix_time_in_tz(ts_midnight, &utc, Vt100TimeFormat::H12),
        "12:05 AM"
    );
    let ts_noon = ts_midnight + 11 * 3600 + 55 * 60; // 12:00:00Z
    assert_eq!(
        format_unix_time_in_tz(ts_noon, &utc, Vt100TimeFormat::H24),
        "12:00"
    );
    assert_eq!(
        format_unix_time_in_tz(ts_noon, &utc, Vt100TimeFormat::H12),
        "12:00 PM"
    );

    // Deterministic non-UTC offsets via jiff (UTC-5 and UTC+9).
    let tz_minus5 = jiff::tz::TimeZone::fixed(jiff::tz::offset(-5));
    let tz_plus9 = jiff::tz::TimeZone::fixed(jiff::tz::offset(9));
    assert_eq!(
        format_unix_time_in_tz(ts_evening, &tz_minus5, Vt100TimeFormat::H24),
        "17:13"
    );
    assert_eq!(
        format_unix_time_in_tz(ts_evening, &tz_minus5, Vt100TimeFormat::H12),
        "05:13 PM"
    );
    assert_eq!(
        format_unix_time_in_tz(ts_evening, &tz_plus9, Vt100TimeFormat::H24),
        "07:13"
    );
    assert_eq!(
        format_unix_time_in_tz(ts_evening, &tz_plus9, Vt100TimeFormat::H12),
        "07:13 AM"
    );

    // System local timezone never panics and matches H24/H12 width invariants.
    let sys_tz = jiff::tz::TimeZone::system();
    let local_24 = format_unix_time_in_tz(ts_evening, &sys_tz, Vt100TimeFormat::H24);
    let local_12 = format_unix_time_in_tz(ts_evening, &sys_tz, Vt100TimeFormat::H12);
    assert_eq!(local_24.len(), 5);
    assert_eq!(local_12.len(), 8);
    assert!(local_12.ends_with(" AM") || local_12.ends_with(" PM"));

    // Rendered Messages & Activity honor `timezone: Utc` + `time_format: H12` vs `H24`.
    let theme = Theme::amber();
    let mut cfg = Vt100Config {
        timezone: Vt100Timezone::Utc,
        time_format: Vt100TimeFormat::H12,
        ..Vt100Config::default()
    };
    let mut snap = sample_populated_state().snapshot;
    snap.dashboard.pens[0].inbox_messages = vec![AdminInboxMessageView {
        kind_label: "direct_text".to_owned(),
        sender_handle: "bob".to_owned(),
        sender_pubkey_hex: "bb".repeat(32),
        msg_id_hex: "01".repeat(16),
        sent_at_unix: ts_evening,
        shout_seq: None,
        body_text: "hello time format".to_owned(),
        pinned: false,
    }];
    let mut state = TuiState::new_with_config(None, snap, cfg.clone());
    state.push_log_at(LogLevel::Info, "activity-time-check", ts_midnight);

    state.set_right_tab(RightTab::Messages);
    let msg_12h = buffer_text(&render_to_terminal(120, 30, &state, &theme));
    assert!(
        msg_12h.contains("10:13 PM  DM <-   @bob: hello time format"),
        "expected 12h UTC message timestamp:\n{msg_12h}"
    );

    state.set_right_tab(RightTab::Activity);
    let act_12h = buffer_text(&render_to_terminal(120, 30, &state, &theme));
    assert!(
        act_12h.contains("12:05 AM INFO  activity-time-check"),
        "expected 12h UTC activity timestamp:\n{act_12h}"
    );

    cfg.time_format = Vt100TimeFormat::H24;
    state.config = cfg;
    let act_24h = buffer_text(&render_to_terminal(120, 30, &state, &theme));
    assert!(
        act_24h.contains("00:05 INFO  activity-time-check"),
        "expected 24h UTC activity timestamp:\n{act_24h}"
    );
}

#[test]
fn step3_default_panel_and_tab_and_agent_result_hiding_and_bell_rules() {
    let theme = Theme::amber();
    let cfg = Vt100Config {
        default_panel: Vt100DefaultPanel::Shares,
        default_tab: Vt100DefaultTab::Activity,
        clipboard: Vt100ClipboardMode::Off,
        bell_on_message: true,
        muted_pens: vec!["pen-b".to_owned()],
        show_agent_results: false,
        ..Vt100Config::default()
    };

    let base_snap = sample_multi_pen_state().snapshot;
    let mut state = TuiState::new_with_config(None, base_snap, cfg);
    assert_eq!(state.focus, FocusPanel::Shares);
    assert_eq!(state.right_tab, RightTab::Activity);
    assert_eq!(state.config.clipboard, Vt100ClipboardMode::Off);
    assert!(!state.take_pending_bell());

    // 1. AgentResult arrives on unmuted pen-a while `show_agent_results == false`:
    //    MUST NOT increment pen_total_message_items, unread count/badges, Messages rows, or bell!
    let mut snap_agent = state.snapshot.clone();
    snap_agent.dashboard.pens[0]
        .agent_results
        .push(AdminAgentResultView {
            msg_id_hex: "aa".repeat(16),
            sender_handle: "bot".to_owned(),
            sender_pubkey_hex: "cc".repeat(32),
            sent_at_unix: 1_700_000_100,
            size_bytes: 128,
        });
    assert_eq!(
        pen_total_message_items(&snap_agent.dashboard.pens[0], false),
        0
    );
    assert_eq!(
        pen_total_message_items(&snap_agent.dashboard.pens[0], true),
        1
    );

    state.apply_snapshot(snap_agent);
    assert_eq!(state.unread_messages_for_pen("pen-a"), 0);
    assert_eq!(state.active_pen_unread_messages(), 0);
    assert!(
        !state.take_pending_bell(),
        "AgentResult must NOT trigger bell when show_agent_results == false"
    );

    let rendered_details = buffer_text(&render_to_terminal(120, 30, &state, &theme));
    assert!(!rendered_details.contains("Messages(1)"));
    assert!(!rendered_details.contains("●1"));
    assert!(!rendered_details.contains('\x07'));

    state.set_right_tab(RightTab::Messages);
    let rendered_msg = buffer_text(&render_to_terminal(120, 30, &state, &theme));
    assert!(!rendered_msg.contains("[AGENT aaaaaaaa]"));
    state.set_right_tab(RightTab::Details);

    // 2. Human DM arrives on MUTED pen-b -> updates unread count, but MUST NOT ring bell!
    let mut snap_muted_dm = state.snapshot.clone();
    snap_muted_dm.dashboard.pens[1]
        .inbox_messages
        .push(AdminInboxMessageView {
            kind_label: "direct_text".to_owned(),
            sender_handle: "bob".to_owned(),
            sender_pubkey_hex: "bb".repeat(32),
            msg_id_hex: "bb".repeat(16),
            sent_at_unix: 1_700_000_200,
            shout_seq: None,
            body_text: "muted pen message".to_owned(),
            pinned: false,
        });
    state.apply_snapshot(snap_muted_dm);
    assert_eq!(state.unread_messages_for_pen("pen-b"), 1);
    assert!(
        !state.take_pending_bell(),
        "muted_pens entry must suppress bell_on_message"
    );

    // 3. Human DM arrives on unmuted pen-a -> rings bell ONCE and updates unread count!
    let mut snap_human_dm = state.snapshot.clone();
    snap_human_dm.dashboard.pens[0]
        .inbox_messages
        .push(AdminInboxMessageView {
            kind_label: "direct_text".to_owned(),
            sender_handle: "bob".to_owned(),
            sender_pubkey_hex: "bb".repeat(32),
            msg_id_hex: "cc".repeat(16),
            sent_at_unix: 1_700_000_300,
            shout_seq: None,
            body_text: "wake up".to_owned(),
            pinned: false,
        });
    state.apply_snapshot(snap_human_dm);
    assert_eq!(state.unread_messages_for_pen("pen-a"), 1);
    assert!(
        state.take_pending_bell(),
        "human DM on unmuted pen must ring bell"
    );
    assert!(
        !state.take_pending_bell(),
        "bell flag must clear after take"
    );

    // 4. Human shout on unmuted pen-a -> rings bell!
    let mut snap_shout = state.snapshot.clone();
    snap_shout.dashboard.pens[0]
        .inbox_messages
        .push(AdminInboxMessageView {
            kind_label: "shout".to_owned(),
            sender_handle: "alice".to_owned(),
            sender_pubkey_hex: "aa".repeat(32),
            msg_id_hex: "dd".repeat(16),
            sent_at_unix: 1_700_000_400,
            shout_seq: Some(1),
            body_text: "team shout".to_owned(),
            pinned: false,
        });
    state.apply_snapshot(snap_shout);
    assert!(
        state.take_pending_bell(),
        "shout on unmuted pen must ring bell"
    );

    // 5. Live door knock on unmuted pen-a rings bell; live door knock on muted pen-b does NOT!
    let now = Instant::now();
    assert!(state.enqueue_live_door_knock("pen-b", sample_knock("kb1", "111-222", false), now));
    assert!(
        !state.take_pending_bell(),
        "door knock on muted pen-b must not ring bell"
    );
    assert!(state.enqueue_live_door_knock("pen-a", sample_knock("ka1", "333-444", false), now));
    assert!(
        state.take_pending_bell(),
        "door knock on unmuted pen-a must ring bell"
    );

    // 6. Passive approvals refresh: initial hydration must NOT ring bell; subsequent new request
    //    on unmuted pen-a DOES ring bell, while muted pen-b does NOT.
    state.apply_pen_pending_approvals(
        "pen-a".to_owned(),
        PenPendingApprovals {
            items: vec![PendingRequestItem::OwnerDeviceAdd {
                msg_id_hex: "11".repeat(16),
                authoritative_handle: "bob".to_owned(),
                requester_device_name: "laptop".to_owned(),
                new_device_name: "tablet".to_owned(),
                fingerprint: "1111-2222-3333-4444".to_owned(),
            }],
            invalid_owner_requests: 0,
            last_checked_unix: 1_700_000_500,
            vault_locked: false,
        },
    );
    assert!(
        !state.take_pending_bell(),
        "initial passive approvals hydration must not ring bell"
    );
    state.apply_pen_pending_approvals(
        "pen-a".to_owned(),
        PenPendingApprovals {
            items: vec![
                PendingRequestItem::OwnerDeviceAdd {
                    msg_id_hex: "11".repeat(16),
                    authoritative_handle: "bob".to_owned(),
                    requester_device_name: "laptop".to_owned(),
                    new_device_name: "tablet".to_owned(),
                    fingerprint: "1111-2222-3333-4444".to_owned(),
                },
                PendingRequestItem::OwnerDeviceAdd {
                    msg_id_hex: "22".repeat(16),
                    authoritative_handle: "bob".to_owned(),
                    requester_device_name: "laptop".to_owned(),
                    new_device_name: "phone".to_owned(),
                    fingerprint: "5555-6666-7777-8888".to_owned(),
                },
            ],
            invalid_owner_requests: 0,
            last_checked_unix: 1_700_000_600,
            vault_locked: false,
        },
    );
    assert!(
        state.take_pending_bell(),
        "new passive approval request on unmuted pen-a must ring bell"
    );

    // 7. When `bell_on_message == false`, no bell ever fires.
    state.config.bell_on_message = false;
    assert!(state.enqueue_live_door_knock("pen-a", sample_knock("ka2", "555-666", false), now));
    assert!(!state.take_pending_bell());

    // 8. Post-flush `emit_bell` writes exact BEL (`\x07`).
    let mut out = Vec::new();
    emit_bell(&mut out).expect("emit_bell");
    assert_eq!(out, b"\x07");
}

#[test]
fn step3_open_share_in_browser_key_gating_and_ssh_guard() {
    use std::ffi::OsStr;

    let now = Instant::now();
    let mut state = sample_populated_state();
    // Ensure a Folder share exists too alongside Web (`photos`) and Game (`mc`).
    state.snapshot.dashboard.pens[0]
        .shares
        .push(AdminShareView {
            share_slug: "docs".to_owned(),
            fqdn: "docs--homepen.p.example.net".to_owned(),
            display_name: "Docs".to_owned(),
            kind: HostShareKind::Folder,
            game_proto: None,
            default_port: None,
            stream_http_identity: false,
            stream_allow_relay: false,
            host_pubkey_hex: "aa".repeat(32),
            host_device_name: "mini".to_owned(),
            hosted_by_this_device: true,
            upstream_target: Some("/srv/docs".to_owned()),
            cert_status: Some("ready".to_owned()),
        });
    state.sync_all_panel_selections();

    // 1. Pressing `O` outside [3] Shares is ignored with an info toast.
    state.focus = FocusPanel::Pens;
    assert_eq!(press(&mut state, KeyCode::Char('O'), now), KeyAction::None);
    assert!(
        state
            .toast
            .as_ref()
            .is_some_and(|(_, msg, _)| msg.contains("[3] Shares"))
    );

    // 2. On [3] Shares with Web share selected on active pen -> OpenShareInBrowser!
    state.focus = FocusPanel::Shares;
    assert_eq!(
        press(&mut state, KeyCode::Char('O'), now),
        KeyAction::OpenShareInBrowser {
            url: "https://photos--homepen.p.example.net".to_owned(),
            share_slug: "photos".to_owned(),
        }
    );

    // 3. Game share (`mc`, index 2 after `photos` and `wiki`) -> strictly refused!
    let _ = press(&mut state, KeyCode::Char('j'), now); // wiki (Web)
    let _ = press(&mut state, KeyCode::Char('j'), now); // mc (Game)
    assert_eq!(press(&mut state, KeyCode::Char('O'), now), KeyAction::None);
    assert!(
        resolve_open_share_url(&state)
            .unwrap_err()
            .contains("Listeners use hogman connect")
    );

    // 4. Folder share (`docs`, index 3) -> allowed!
    let _ = press(&mut state, KeyCode::Char('j'), now);
    assert_eq!(
        press(&mut state, KeyCode::Char('O'), now),
        KeyAction::OpenShareInBrowser {
            url: "https://docs--homepen.p.example.net".to_owned(),
            share_slug: "docs".to_owned(),
        }
    );

    // 5. Mismatched FQDN pen slug -> strictly refused by ShareLabel::parse_fqdn!
    let docs_idx = state.snapshot.dashboard.pens[0].shares.len() - 1;
    state.snapshot.dashboard.pens[0].shares[docs_idx].fqdn =
        "docs--otherpen.p.example.net".to_owned();
    state.sync_all_panel_selections();
    let _ = press(&mut state, KeyCode::Char('G'), now);
    assert!(
        resolve_open_share_url(&state)
            .unwrap_err()
            .contains("does not match this active pen")
    );
    state.snapshot.dashboard.pens[0].shares[docs_idx].fqdn =
        "docs--homepen.p.example.net".to_owned();
    state.sync_all_panel_selections();
    let _ = press(&mut state, KeyCode::Char('g'), now);

    // 6. Non-active pen status (`frozen`, `pending_delete`, `quarantined`) -> strictly refused!
    for bad_status in ["frozen", "pending_delete", "quarantined", "pending"] {
        state.snapshot.dashboard.pens[0].status = bad_status.to_owned();
        let err = resolve_open_share_url(&state).expect_err("non-active pen must fail");
        assert!(err.contains("must be active"), "status={bad_status}: {err}");
    }
    state.snapshot.dashboard.pens[0].status = "active".to_owned();

    // 7. Stale share selection -> strictly refused!
    state.panel_state_mut(FocusPanel::Shares).stale_disappeared = true;
    assert!(
        resolve_open_share_url(&state)
            .unwrap_err()
            .contains("Selection changed")
    );
    state.panel_state_mut(FocusPanel::Shares).stale_disappeared = false;

    // 8. SSH guard (`SSH_CONNECTION` or `SSH_TTY`) -> NEVER spawns browser, shows exact toast!
    let mut launched: Vec<String> = Vec::new();
    execute_open_share_in_browser_with(
        &mut state,
        "https://photos--homepen.p.example.net",
        Some(OsStr::new("192.0.2.1 22 192.0.2.2 22")),
        None,
        now,
        |u| {
            launched.push(u.to_owned());
            Ok(())
        },
    );
    assert!(launched.is_empty(), "SSH_CONNECTION must block launcher");
    assert_eq!(
        state.toast.as_ref().map(|(_, m, _)| m.as_str()),
        Some("SSH session — press y to copy URL")
    );

    execute_open_share_in_browser_with(
        &mut state,
        "https://photos--homepen.p.example.net",
        None,
        Some(OsStr::new("/dev/pts/0")),
        now,
        |u| {
            launched.push(u.to_owned());
            Ok(())
        },
    );
    assert!(launched.is_empty(), "SSH_TTY must block launcher");
    assert_eq!(
        state.toast.as_ref().map(|(_, m, _)| m.as_str()),
        Some("SSH session — press y to copy URL")
    );

    // 9. Local non-SSH session invokes launcher with validated URL.
    execute_open_share_in_browser_with(
        &mut state,
        "https://photos--homepen.p.example.net",
        None,
        None,
        now,
        |u| {
            launched.push(u.to_owned());
            Ok(())
        },
    );
    assert_eq!(launched, vec!["https://photos--homepen.p.example.net"]);

    // 10. Help modal & Share inspector surface `O` hint cleanly.
    let theme = Theme::amber();
    state.toast = None;
    state.set_right_tab(RightTab::Details);
    let shares_view = buffer_text(&render_to_terminal(120, 32, &state, &theme));
    assert!(shares_view.contains("[O] open in browser"));
    assert!(shares_view.contains("O:open-url"));

    state.open_modal_at(ModalState::Help, now);
    let help_view = buffer_text(&render_to_terminal(120, 36, &state, &theme));
    assert!(help_view.contains("Open selected web/folder share in browser"));
}

#[test]
fn step3_vt100_cli_refresh_secs_clap_parsing_and_precedence() {
    use crate::cli::{Cli, Commands};
    use clap::Parser;

    // Omitted `--refresh-secs` parses as None so vt100.json takes precedence over default 5.
    let cli_none = Cli::try_parse_from(["hogman", "vt100"]).expect("parse vt100");
    let Commands::Vt100 { refresh_secs, .. } = cli_none.command else {
        panic!("expected Vt100 command");
    };
    assert_eq!(refresh_secs, None);

    let cfg = Vt100Config {
        refresh_secs: 20,
        ..Vt100Config::default()
    };
    assert_eq!(cfg.effective_refresh_secs(refresh_secs), 20);
    assert_eq!(
        Vt100Config::default().effective_refresh_secs(refresh_secs),
        5
    );

    // Explicit `--refresh-secs` overrides vt100.json.
    let cli_override =
        Cli::try_parse_from(["hogman", "vt100", "--refresh-secs", "9"]).expect("parse 9");
    let Commands::Vt100 { refresh_secs, .. } = cli_override.command else {
        panic!("expected Vt100 command");
    };
    assert_eq!(refresh_secs, Some(9));
    assert_eq!(cfg.effective_refresh_secs(refresh_secs), 9);

    // Out-of-range values (< 2 or > 300) are rejected by Clap.
    assert!(Cli::try_parse_from(["hogman", "vt100", "--refresh-secs", "1"]).is_err());
    assert!(Cli::try_parse_from(["hogman", "vt100", "--refresh-secs", "301"]).is_err());
}

#[test]
fn pr3_vt100_stream_service_str_badge_suppresses_https_osc8_and_browser_open() {
    let now = Instant::now();
    let mut state = sample_populated_state();
    // Append TWO stream services sharing the same slug on two distinct hosts to verify
    // `share_keys()` never collides and `[STR]` renders cleanly!
    state.snapshot.dashboard.pens[0].shares.push(AdminShareView {
        share_slug: "tickets".to_owned(),
        fqdn: String::new(),
        display_name: "tickets".to_owned(),
        kind: HostShareKind::Stream,
        game_proto: None,
        default_port: None,
        stream_http_identity: true,
        stream_allow_relay: true,
        host_pubkey_hex: "aa".repeat(32),
        host_device_name: "laptop".to_owned(),
        hosted_by_this_device: true,
        upstream_target: Some("127.0.0.1:8090".to_owned()),
        cert_status: None,
    });
    state.snapshot.dashboard.pens[0].shares.push(AdminShareView {
        share_slug: "tickets".to_owned(),
        fqdn: String::new(),
        display_name: "tickets".to_owned(),
        kind: HostShareKind::Stream,
        game_proto: None,
        default_port: None,
        stream_http_identity: false,
        stream_allow_relay: false,
        host_pubkey_hex: "bb".repeat(32),
        host_device_name: "nas-box".to_owned(),
        hosted_by_this_device: false,
        upstream_target: None,
        cert_status: None,
    });
    state.sync_all_panel_selections();

    // Verify share_keys are unique even when two hosts share the same stream slug!
    let keys = state.share_keys();
    let uniq: std::collections::HashSet<&String> = keys.iter().collect();
    assert_eq!(
        uniq.len(),
        keys.len(),
        "share_keys must remain unique across multi-host stream slugs: {keys:?}"
    );

    // Select the first `[STR]` item (`tickets` on `aa..`).
    state.focus = FocusPanel::Shares;
    state.set_right_tab(RightTab::Details);
    for _ in 0..3 {
        let _ = press(&mut state, KeyCode::Char('j'), now);
    }
    let selected = state.selected_share().unwrap().expect("selected stream");
    assert_eq!(selected.kind, HostShareKind::Stream);
    assert_eq!(selected.share_slug, "tickets");

    // 1. Render panel & inspector: MUST show `[TCP]` and Connect CLI, NEVER `https://` or `[O]`!
    let theme = Theme::amber();
    let (rendered_buf, out) = render_with_output_to_terminal(120, 36, &state, &theme);
    let text = buffer_text(&rendered_buf);
    assert!(text.contains("[TCP]"), "expected [TCP] badge:\n{text}");
    assert!(
        text.contains("Listener (TCP)"),
        "expected Listener inspector header:\n{text}"
    );
    assert!(
        text.contains("hogman connect --pen homepen tickets --peer"),
        "expected Connect CLI with disambiguating --peer in inspector:\n{text}"
    );
    assert!(
        text.contains("http_identity, direct_only=false"),
        "expected listener mode label:\n{text}"
    );
    assert!(
        !text.contains("https://tickets"),
        "Stream must NEVER render an https:// URL:\n{text}"
    );
    assert!(
        !text.contains("[O] open in browser"),
        "Stream inspector must NOT show [O] open in browser:\n{text}"
    );
    assert!(
        out.links.is_empty(),
        "HostShareKind::Stream must NEVER emit OSC 8 links: {:?}",
        out.links
    );

    // 2. Pressing `O` on `[TCP]` refuses to launch a browser and shows a clean status note!
    let open_err = resolve_open_share_url(&state)
        .expect_err("O on HostShareKind::Stream must refuse browser open");
    assert!(
        open_err.contains("hogman connect") && open_err.contains("not a browser"),
        "unexpected O refusal message: {open_err}"
    );
    assert_eq!(press(&mut state, KeyCode::Char('O'), now), KeyAction::None);
    assert!(
        state
            .toast
            .as_ref()
            .is_some_and(|(_, m, _)| m.contains("hogman connect")),
        "pressing O on [TCP] must set status toast: {:?}",
        state.toast
    );

    // 3. Pressing `y` copies the exact `hogman connect` command with disambiguating `--peer`
    //    because multiple hosts advertise `tickets`!
    match press(&mut state, KeyCode::Char('y'), now) {
        KeyAction::CopyToClipboard { payload, .. } => {
            assert_eq!(
                payload,
                format!("hogman connect --pen homepen tickets --peer {}", "aa".repeat(32))
            );
        }
        other => panic!("expected KeyAction::CopyToClipboard on y, got {other:?}"),
    }

    // 4. Pressing `x` on `[TCP]` refuses RemoveShare modal and directs to `hogman listen remove`!
    assert_eq!(press(&mut state, KeyCode::Char('x'), now), KeyAction::None);
    assert!(
        state.modal.is_none(),
        "x on [TCP] must NOT open RemoveShare modal"
    );
    assert!(
        state.toast.as_ref().is_some_and(|(_, m, _)| {
            m.contains("hogman listen remove tickets --pen homepen")
                && m.contains("hogman apply --prune")
        }),
        "x on [STR] must point user to hogman.toml + hogman apply --prune: {:?}",
        state.toast
    );
}

#[test]
fn vt100_owner_vault_unlock_modal_masks_cleartext_preserves_spaces_and_handles_u_l() {
    let mut state = sample_populated_state();
    state.snapshot.dashboard.pens[0].owner_vault_sealed = true;
    let now = Instant::now();

    // 1. Sealed locked pen renders [VAULT LOCKED] top-bar badge and locked banner in [4].
    let locked_frame = buffer_text(&render_to_terminal(110, 32, &state, &Theme::amber()));
    assert!(
        locked_frame.contains("[VAULT LOCKED]"),
        "expected [VAULT LOCKED] badge in top bar:\n{locked_frame}"
    );
    assert!(
        locked_frame.contains("Vault locked"),
        "expected locked banner in [4] Doors & Requests:\n{locked_frame}"
    );

    // 2. Pressing `U` opens UnlockOwnerVault modal; typing password with spaces renders ONLY
    //    the fixed-width pulsing indicator (never cleartext and never length-leaking bullets!)
    //    and redacts both content and length from Debug output.
    assert_eq!(press(&mut state, KeyCode::Char('U'), now), KeyAction::None);
    assert!(matches!(
        state.modal,
        Some(ModalState::UnlockOwnerVault { .. })
    ));

    let secret_pw = "  secret-pw-99!  ";
    for ch in secret_pw.chars() {
        assert_eq!(press(&mut state, KeyCode::Char(ch), now), KeyAction::None);
    }

    let modal_dbg = format!("{:?}", state.modal);
    assert!(modal_dbg.contains("[REDACTED]"), "modal debug={modal_dbg}");
    assert!(
        modal_dbg.contains("non_empty: true"),
        "modal debug should report non_empty only: {modal_dbg}"
    );
    assert!(
        !modal_dbg.contains("char_len"),
        "Debug must never leak secret password length: {modal_dbg}"
    );
    assert!(
        !modal_dbg.contains("secret-pw-99!"),
        "Debug must never leak secret password: {modal_dbg}"
    );

    let (modal_term, modal_out) = render_with_output_to_terminal(110, 32, &state, &Theme::amber());
    let modal_frame = buffer_text(&modal_term);
    assert!(
        !modal_frame.contains("secret-pw-99!"),
        "Ratatui frame must NEVER render cleartext password:\n{modal_frame}"
    );
    assert!(
        !modal_frame.contains("••"),
        "Ratatui unlock modal must NEVER render length-leaking repeated bullets:\n{modal_frame}"
    );
    assert!(
        ["[•  ]", "[ • ]", "[  •]"]
            .iter()
            .any(|frame| modal_frame.contains(frame)),
        "Ratatui unlock modal must render fixed-width pulse indicator:\n{modal_frame}"
    );
    assert_eq!(
        modal_out.cursor_pos, None,
        "cursor_pos must be None while password is non-empty so column never leaks length"
    );

    // 3. Pressing Enter submits exact untrimmed password in RedactedPassword and closes modal.
    let submitted = press(&mut state, KeyCode::Enter, now);
    let action_dbg = format!("{submitted:?}");
    assert!(action_dbg.contains("[REDACTED]"), "action debug={action_dbg}");
    assert!(!action_dbg.contains("secret-pw-99!"));
    match submitted {
        KeyAction::UnlockOwnerVault {
            pen_slug,
            password,
            ..
        } => {
            assert_eq!(pen_slug, "homepen");
            assert_eq!(password.0.as_str(), secret_pw);
        }
        other => panic!("expected UnlockOwnerVault, got {other:?}"),
    }
    assert!(state.modal.is_none());

    // 4. Pressing `L` triggers KeyAction::LockOwnerVaults.
    assert_eq!(
        press(&mut state, KeyCode::Char('L'), now),
        KeyAction::LockOwnerVaults
    );

    // 5. SecretModalInput rejects multi-line / control-char paste and oversized paste,
    //    advances activity_tick on paste, and resets on clear.
    let mut secret_in = crate::tui::state::SecretModalInput::default();
    assert!(secret_in.is_empty());
    assert_eq!(secret_in.activity_tick(), 0);
    assert!(secret_in.paste("line1\nline2").is_err());
    assert!(secret_in.paste("line1\r\nline2\r\n").is_err());
    assert!(secret_in.paste("line1\rline2").is_err());
    assert_eq!(secret_in.activity_tick(), 0);
    assert!(secret_in.is_empty());
    assert!(secret_in.paste("  keep-spaces  \r\n").is_ok());
    assert_eq!(secret_in.as_str(), "  keep-spaces  ");
    assert!(!secret_in.is_empty());
    assert_eq!(secret_in.activity_tick(), 1);
    secret_in.clear();
    assert!(secret_in.is_empty());
    assert_eq!(secret_in.activity_tick(), 0);
}

#[test]
fn vt100_owner_vault_unlock_modal_never_leaks_length_and_supports_pulse_clear_and_backspace() {
    let mut state = sample_populated_state();
    state.snapshot.dashboard.pens[0].owner_vault_sealed = true;
    let now = Instant::now();
    let theme = Theme::amber();

    assert_eq!(press(&mut state, KeyCode::Char('U'), now), KeyAction::None);

    let extract_password_row = |term: &Terminal<TestBackend>| -> String {
        buffer_rows(term)
            .into_iter()
            .find(|r| r.contains("Owner password: "))
            .expect("Owner password row must render")
    };
    let extract_indicator = |row: &str| -> String {
        let after = row
            .split_once("Owner password: ")
            .expect("prompt prefix")
            .1;
        // Strip right modal border (`│`/`┃`/`║`) and surrounding padding spaces.
        let inner = after.split(['│', '┃', '║']).next().unwrap_or(after);
        inner.trim().to_owned()
    };

    // 1. Empty modal renders no pulse indicator and places cursor at fixed prompt end.
    let (empty_term, empty_out) = render_with_output_to_terminal(110, 32, &state, &theme);
    let empty_row = extract_password_row(&empty_term);
    assert_eq!(extract_indicator(&empty_row), "");
    let empty_cursor = empty_out
        .cursor_pos
        .expect("empty password field should show cursor at fixed prompt start");

    // 2. Typing advances pulse frame through all 3 fixed-width frames without changing column
    //    width or advancing cursor_pos.
    let mut observed_indicators = Vec::new();
    for ch in ['a', 'b', 'c', 'd'] {
        assert_eq!(press(&mut state, KeyCode::Char(ch), now), KeyAction::None);
        let (term, out) = render_with_output_to_terminal(110, 32, &state, &theme);
        assert_eq!(
            out.cursor_pos, None,
            "cursor_pos must stay None for non-empty password"
        );
        let ind = extract_indicator(&extract_password_row(&term));
        assert_eq!(ind.chars().count(), 5, "indicator width must stay 5: {ind:?}");
        observed_indicators.push(ind);
    }
    assert_eq!(
        observed_indicators,
        vec!["[ • ]", "[  •]", "[•  ]", "[ • ]"]
    );

    // 3. Invisible cursor navigation (Left/Right/Home/End/Delete) is ignored so typing stays
    //    predictably at end-of-buffer.
    for nav in [
        KeyCode::Left,
        KeyCode::Home,
        KeyCode::Right,
        KeyCode::End,
        KeyCode::Delete,
    ] {
        assert_eq!(press(&mut state, nav, now), KeyAction::None);
    }
    assert_eq!(press(&mut state, KeyCode::Char('e'), now), KeyAction::None);
    if let Some(ModalState::UnlockOwnerVault { ref input, .. }) = state.modal {
        assert_eq!(input.as_str(), "abcde");
    } else {
        panic!("expected UnlockOwnerVault modal");
    }

    // 4. Backspacing all 5 chars clears the indicator back to empty and restores fixed cursor.
    for _ in 0..5 {
        assert_eq!(
            press(&mut state, KeyCode::Backspace, now),
            KeyAction::None
        );
    }
    let (backspaced_term, backspaced_out) =
        render_with_output_to_terminal(110, 32, &state, &theme);
    assert_eq!(extract_indicator(&extract_password_row(&backspaced_term)), "");
    assert_eq!(backspaced_out.cursor_pos, Some(empty_cursor));

    // 5. 1-char, 12-char, and 40-char passwords render identical 5-column footprint and
    //    `cursor_pos == None`, and Ctrl+U clears back to empty.
    for len in [1usize, 12, 40] {
        assert_eq!(
            handle_key_event_at(
                &mut state,
                KeyCode::Char('u'),
                KeyModifiers::CONTROL,
                KeyEventKind::Press,
                now,
            ),
            KeyAction::None
        );
        let (cleared_term, cleared_out) =
            render_with_output_to_terminal(110, 32, &state, &theme);
        assert_eq!(extract_indicator(&extract_password_row(&cleared_term)), "");
        assert_eq!(cleared_out.cursor_pos, Some(empty_cursor));

        for _ in 0..len {
            assert_eq!(press(&mut state, KeyCode::Char('z'), now), KeyAction::None);
        }
        let (term, out) = render_with_output_to_terminal(110, 32, &state, &theme);
        let row = extract_password_row(&term);
        let ind = extract_indicator(&row);
        assert_eq!(
            ind.chars().count(),
            5,
            "password of len {len} must have fixed 5-col indicator, got {ind:?}"
        );
        assert!(
            ["[•  ]", "[ • ]", "[  •]"].contains(&ind.as_str()),
            "unexpected pulse frame for len {len}: {ind:?}"
        );
        assert_eq!(
            out.cursor_pos, None,
            "password of len {len} must never expose cursor_pos"
        );
        assert_eq!(
            row.chars().count(),
            empty_row.chars().count(),
            "rendered row width must be invariant for len {len}"
        );
    }
}

#[test]
fn vt100_open_door_config_owner_toggles_friend_vs_own_device_and_renders_live_hint() {
    use hogman_dag::pobox::POBOX_DEFAULT_MAX_DROPS;

    let now = Instant::now();
    let theme = Theme::amber();

    // 1. Owner opens `[o]` modal -> defaults to Friend (`JoinPen`), toggles via Tab/Down to Own Device (`AddOwnDevice`).
    let mut state = sample_multi_pen_state();
    let _ = press(&mut state, KeyCode::Char('o'), now);
    assert!(matches!(
        state.modal,
        Some(ModalState::OpenDoorConfig {
            local_is_owner: true,
            door_kind: DoorKind::JoinPen,
            ttl_preset: DoorTtlPreset::OneHour,
            ..
        })
    ));
    let friend_text = buffer_text(&render_to_terminal(100, 30, &state, &theme));
    assert!(friend_text.contains("[ Friend ]") && friend_text.contains("[ Own Device ]"));
    assert!(friend_text.contains("streams knocks until closed"));

    // Toggle to Own Device via Tab.
    let _ = press(&mut state, KeyCode::Tab, now);
    assert!(matches!(
        state.modal,
        Some(ModalState::OpenDoorConfig {
            local_is_owner: true,
            door_kind: DoorKind::AddOwnDevice,
            ..
        })
    ));
    let own_text = buffer_text(&render_to_terminal(100, 30, &state, &theme));
    assert!(own_text.contains("AddOwnDevice (own device"));
    assert!(own_text.contains("single-use"));

    // Enter emits `KeyAction::OpenDoor { own_device: true, max_drops: 1 }`.
    assert_eq!(
        press(&mut state, KeyCode::Enter, now),
        KeyAction::OpenDoor {
            pen_slug: "pen-a".to_owned(),
            ttl_secs: 3_600,
            max_drops: 1,
            own_device: true,
        }
    );

    // Toggle back to Friend -> emits `own_device: false, max_drops: 100`.
    let _ = press(&mut state, KeyCode::Char('o'), now);
    let _ = press(&mut state, KeyCode::Down, now);
    let _ = press(&mut state, KeyCode::Up, now);
    assert_eq!(
        press(&mut state, KeyCode::Enter, now),
        KeyAction::OpenDoor {
            pen_slug: "pen-a".to_owned(),
            ttl_secs: 3_600,
            max_drops: POBOX_DEFAULT_MAX_DROPS,
            own_device: false,
        }
    );

    // 2. Non-owner stays locked on `AddOwnDevice` even when pressing Tab/Down.
    let mut mem = sample_multi_pen_state();
    mem.select_pen("pen-b");
    let _ = press(&mut mem, KeyCode::Char('o'), now);
    let _ = press(&mut mem, KeyCode::Tab, now);
    assert!(matches!(
        mem.modal,
        Some(ModalState::OpenDoorConfig {
            local_is_owner: false,
            door_kind: DoorKind::AddOwnDevice,
            ..
        })
    ));

    // 3. `OpenDoorLive` for owner `AddOwnDevice` shows handoff + server enable pointer and keeps
    //    the 94-char `hgd1.` key at `x = 0` with zero side borders.
    let mut live_state = sample_populated_state();
    let mut own_view = sample_door_view(Vec::new());
    own_view.door_kind = DoorKind::AddOwnDevice;
    own_view.role_label = "AddOwnDevice".to_owned();
    own_view.max_knocks = 1;
    live_state.active_door = Some(own_view);
    live_state.open_modal_at(
        ModalState::OpenDoorLive {
            pen_slug: "homepen".to_owned(),
        },
        now,
    );
    let (term, out) = render_with_output_to_terminal(120, 36, &live_state, &theme);
    assert_eq!(out.modal_rect.unwrap().x, 0);
    let rows = buffer_rows(&term);
    let key_row = rows
        .iter()
        .find(|r| r.starts_with(SAMPLE_DOOR_KEY_94))
        .expect("94-char hgd1. key must start at x=0");
    for side_border in ['│', '┃', '║'] {
        assert!(!key_row.contains(side_border));
    }
    let live_text = buffer_text(&term);
    assert!(live_text.contains("hogman knock --stdin"));
    assert!(live_text.contains("no handle needed"));
    assert!(live_text.contains("hogman server enable <handle> <device-name>"));

    // 4. `OpenDoorLive` for non-owner `AddOwnDevice` also shows `hogman knock --stdin` /
    //    `no handle needed`, without the owner-only `hogman server enable` hint.
    let mut mem_live_state = sample_multi_pen_state();
    mem_live_state.select_pen("pen-b");
    let mut mem_own_view = sample_door_view(Vec::new());
    mem_own_view.pen_slug = "pen-b".to_owned();
    mem_own_view.door_kind = DoorKind::AddOwnDevice;
    mem_own_view.role_label = "AddOwnDevice".to_owned();
    mem_own_view.max_knocks = 1;
    mem_live_state.active_door = Some(mem_own_view);
    mem_live_state.open_modal_at(
        ModalState::OpenDoorLive {
            pen_slug: "pen-b".to_owned(),
        },
        now,
    );
    let (mem_term, _) = render_with_output_to_terminal(120, 36, &mem_live_state, &theme);
    let mem_live_text = buffer_text(&mem_term);
    assert!(mem_live_text.contains("hogman knock --stdin"));
    assert!(mem_live_text.contains("no handle needed"));
    assert!(!mem_live_text.contains("hogman server enable"));

    // 5. `ApproveKnock` for `AddOwnDevice` MUST require exact typed 6-digit SAS (rejects bare `y`).
    let own_modal = ModalState::ApproveKnock {
        pen_slug: "pen-b".to_owned(),
        door_id_hex: "01".repeat(16),
        knock_id: "02".repeat(16),
        door_kind: DoorKind::AddOwnDevice,
        handle: "alice".to_owned(),
        device_name: "alice-phone".to_owned(),
        fingerprint: "1122-3344-5566-7788".to_owned(),
        wants_host: false,
        client_only: false,
        sas_code: "654-321".to_owned(),
        is_owner_handle_collision: false,
        pending_restore_member_id: None,
        from_live_door: true,
        input: ModalInput::default(),
        error: None,
    };
    assert!(matches!(
        evaluate_modal_confirmation(&own_modal, "y"),
        ModalConfirmDecision::Invalid(_)
    ));
    assert!(matches!(
        evaluate_modal_confirmation(&own_modal, "yes"),
        ModalConfirmDecision::Invalid(_)
    ));
    assert!(matches!(
        evaluate_modal_confirmation(&own_modal, "111-111"),
        ModalConfirmDecision::Invalid(_)
    ));
    assert_eq!(
        evaluate_modal_confirmation(&own_modal, "n"),
        ModalConfirmDecision::Declined
    );
    assert_eq!(
        evaluate_modal_confirmation(&own_modal, "654-321"),
        ModalConfirmDecision::Confirmed
    );
    assert_eq!(
        evaluate_modal_confirmation(&own_modal, "654321"),
        ModalConfirmDecision::Confirmed
    );
}

#[tokio::test]
async fn vt100_owner_opens_and_directly_approves_own_device_door_live_and_standalone() {
    use super::commands::execute_commit_add_own_forward;
    use super::pobox_door::{PoboxDoorController, inspect_pen_pending_approvals};

    let fx = setup_pobox_tui_fixture("owner-own-device-vt100").await;
    let unlock_cache = std::sync::Arc::new(crate::state::OwnerUnlockCache::new());
    let ctx = CommandContext {
        state_dir: fx.state_dir.clone(),
        using_default_state_dir: false,
        allow_insecure_http: true,
        config: crate::config::HogmanConfig::default(),
        owner_unlock_cache: std::sync::Arc::clone(&unlock_cache),
    };

    // 1. Live path: owner opens own-device door in VT100, second device knocks with wire
    //    placeholder `"own-device"`, owner approves directly via `resolve_knock` -> single-step
    //    `ApprovedOwnerOwnDevice` (zero `pobox/owner` envelope, inherits owner's handle `"owner"`).
    let mut door = PoboxDoorController::with_unlock_cache(
        fx.state_dir.clone(),
        true,
        std::sync::Arc::clone(&unlock_cache),
    )
    .with_poll_interval(Duration::from_millis(25));
    let opened = door.open("farm", 600, 1, true).await.unwrap();
    assert_eq!(opened.door_kind, DoorKind::AddOwnDevice);
    assert_eq!(opened.max_knocks, 1);

    let knocked = submit_test_join_knock(
        &fx.registry_url,
        &opened.door_code,
        hogman_dag::RESERVED_OWN_DEVICE_HANDLE,
        "owner-ipad",
        false,
    )
    .await;

    // Wait for poller to surface the pending knock with inherited handle `"owner"`.
    let mut surfaced_knock = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Some(DoorEvent::Updated(view)) = door.poll_event()
            && let Some(k) = view.pending_knocks.into_iter().next()
        {
            surfaced_knock = Some(k);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let pk = surfaced_knock.expect("live poller must surface owner AddOwnDevice knock");
    assert_eq!(pk.door_kind, DoorKind::AddOwnDevice);
    assert_eq!(pk.handle, "owner");
    assert_eq!(pk.device_name, "owner-ipad");
    assert_eq!(pk.sas_code, knocked.sas);
    assert!(!pk.is_owner_own_device);

    let res = door
        .resolve_knock(DoorKnockDecision::Approve {
            door_id_hex: opened.window_id_hex.clone(),
            knock_id: pk.knock_id.clone(),
            client_only: false,
            confirm_owner_handle: false,
            confirm_restore_handle: None,
        })
        .await
        .expect("live owner own-device approval must succeed");
    assert!(matches!(
        res,
        DoorKnockResolution::ApprovedOwnerOwnDevice {
            ref pen_slug,
            ref handle,
            ref device_name,
            door_closed: true,
            ..
        } if pen_slug == "farm" && handle == "owner" && device_name == "owner-ipad"
    ));
    assert!(
        fx.mock.lock().unwrap().owner_envelopes.is_empty(),
        "live owner own-device approval must NOT forward to pobox/owner"
    );

    // 2. Standalone `[4] Doors & Requests` path: owner opens a second own-device door,
    //    `inspect_pen_pending_approvals` surfaces `PendingRequestItem::AddOwnDrop`, and
    //    `execute_commit_add_own_forward` approves directly with server-enable guidance!
    let opened2 = door.open("farm", 600, 1, true).await.unwrap();
    let knocked2 = submit_test_join_knock(
        &fx.registry_url,
        &opened2.door_code,
        hogman_dag::RESERVED_OWN_DEVICE_HANDLE,
        "owner-mini",
        false,
    )
    .await;
    let inspected = inspect_pen_pending_approvals(
        &fx.state_dir,
        true,
        "farm",
        false,
        &unlock_cache,
    )
    .await
    .unwrap();
    let pending = inspected.into_pen_pending_approvals(crate::ops::unix_now_secs());
    let (door_id_hex, knock_id) = match pending.items.as_slice() {
        [
            PendingRequestItem::AddOwnDrop {
                door_id_hex,
                knock_id,
                handle,
                device_name,
                sas_code,
                ..
            },
        ] => {
            assert_eq!(handle, "owner");
            assert_eq!(device_name, "owner-mini");
            assert_eq!(sas_code, &knocked2.sas);
            (door_id_hex.clone(), knock_id.clone())
        }
        other => panic!("expected sole AddOwnDrop for owner-mini, got {other:?}"),
    };

    let report =
        execute_commit_add_own_forward(ctx, "farm".to_owned(), door_id_hex, knock_id, false).await;
    assert!(
        report.logs.iter().any(|(_, line)| line
            .contains("Approved own device 'owner-mini' for '@owner' in 'farm' (desktop hosting enabled")),
        "expected direct approval log with desktop hosting enabled, got: {:?}",
        report.logs
    );
    assert!(
        report.close_live_door_id.is_some(),
        "single-use door must close on direct approval"
    );
    assert!(
        fx.mock.lock().unwrap().owner_envelopes.is_empty(),
        "standalone owner own-device approval must NOT forward to pobox/owner"
    );

    let store = crate::state::ClientStore::open(fx.state_dir.clone()).unwrap();
    let dir = store
        .get_pen(&fx.group_id)
        .unwrap()
        .directory
        .as_ref()
        .unwrap();
    assert_eq!(dir.members[&knocked.device_pubkey].handle, "owner");
    assert_eq!(dir.members[&knocked.device_pubkey].device_name, "owner-ipad");
    assert_eq!(dir.members[&knocked2.device_pubkey].handle, "owner");
    assert_eq!(
        dir.members[&knocked2.device_pubkey].device_name,
        "owner-mini"
    );
}

#[tokio::test]
async fn vt100_owner_own_device_backfill_requires_typed_6_digit_sas_modal_and_never_auto_backfills()
{
    use super::commands::{
        ModalConfirmDecision, evaluate_modal_confirmation, execute_commit_own_device_backfill,
    };
    use super::pobox_door::{
        PoboxDoorController, commit_pobox_add_own_backfill, inspect_pen_pending_approvals,
    };
    use hogman_dag::{
        AddDeviceOp, CanonicalCbor, LogOp, MEMBER_ID_LEN, PROTOCOL_VERSION, SigAlg,
        SignedDirectorySnapshot, UnsignedLogEntry, wrap_gmk,
    };

    let fx = setup_pobox_tui_fixture("owner-own-bf-vt100").await;
    let unlock_cache = std::sync::Arc::new(crate::state::OwnerUnlockCache::new());
    let ctx = CommandContext {
        state_dir: fx.state_dir.clone(),
        using_default_state_dir: false,
        allow_insecure_http: true,
        config: crate::config::HogmanConfig::default(),
        owner_unlock_cache: std::sync::Arc::clone(&unlock_cache),
    };

    // Upgrade fixture pen to Phase-B (`owner` has mid_owner, member has mid_member, plus
    // existing retired handle).
    let mid_owner = [0xC1u8; MEMBER_ID_LEN];
    let mid_member = [0xC2u8; MEMBER_ID_LEN];
    let mid_former = [0xD2u8; MEMBER_ID_LEN];
    let client = crate::registry_client::RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let kc = crate::state::open_session_keychains(&fx.state_dir, std::sync::Arc::clone(&unlock_cache))
        .unwrap();
    let sk_owner = crate::ops::load_owner_secret_key(&kc, fx.group_id).unwrap();
    let mut store = crate::state::ClientStore::open(fx.state_dir.clone()).unwrap();
    let owner_dev_pk = store.get_pen(&fx.group_id).unwrap().device_pubkey;
    let (mut st, _) = crate::ops::sync_authority_state_from_registry(
        &mut store,
        &client,
        &sk_owner,
        &fx.group_id,
    )
    .await
    .unwrap();
    let gmk = crate::ops::load_verified_pen_gmk(&kc, &st).unwrap();
    let mut pb_dir = store
        .get_pen(&fx.group_id)
        .unwrap()
        .directory
        .clone()
        .unwrap();
    for (pk, prof) in &mut pb_dir.members {
        if *pk == owner_dev_pk {
            prof.member_id = Some(mid_owner);
        } else {
            prof.member_id = Some(mid_member);
        }
    }
    pb_dir
        .retired_handles
        .insert("former".to_owned(), mid_former);
    let dir_seq = store.get_pen(&fx.group_id).unwrap().directory_seq + 1;
    let signed_pb = SignedDirectorySnapshot::sign(
        &sk_owner,
        fx.group_id,
        st.owner_epoch(),
        st.gmk_epoch(),
        dir_seq,
        &gmk,
        &pb_dir,
    )
    .unwrap();
    client
        .put_directory(
            &fx.group_id,
            &sk_owner,
            &signed_pb.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();
    store
        .mutate_pen_atomic(&fx.group_id, |r| {
            r.directory = Some(pb_dir);
            r.directory_seq = dir_seq;
            Ok(())
        })
        .unwrap();

    // Open owner --own-device door, knock from second device, then simulate Layer-0 AddDevice
    // without PUT /directory (crash-recovery state).
    let mut door = PoboxDoorController::with_unlock_cache(
        fx.state_dir.clone(),
        true,
        std::sync::Arc::clone(&unlock_cache),
    );
    let opened = door.open("farm", 600, 1, true).await.unwrap();
    let knocked = submit_test_join_knock(
        &fx.registry_url,
        &opened.door_code,
        hogman_dag::RESERVED_OWN_DEVICE_HANDLE,
        "owner-backfill-box",
        false,
    )
    .await;

    let door_id = crate::ops::pobox_door::parse_door_id_hex(&opened.window_id_hex).unwrap();
    let sk_opener =
        crate::ops::pobox_door::resolve_door_opener_key(&kc, fx.group_id, &door_id).unwrap();
    let batch =
        crate::ops::pobox_door::fetch_and_verify_door_drops(&kc, &client, &sk_opener, &door_id)
            .await
            .unwrap();
    let drop = &batch.drops[0];
    let device_wrap = wrap_gmk(
        &gmk,
        &drop.knock.ek_device,
        &fx.group_id,
        st.owner_epoch(),
        st.gmk_epoch(),
        &drop.knock.pk_device,
    )
    .unwrap();
    let add_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: st.head_seq() + 1,
        prev_hash: st.head_hash(),
        owner_epoch: st.owner_epoch(),
        recovery_epoch: st.recovery_epoch(),
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(device_wrap.wrap_alg),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: drop.knock.pk_device,
            device_key_alg: drop.knock.device_key_alg,
            device_ek: drop.knock.ek_device.clone(),
            device_pop: drop.knock.device_pop,
            is_host: false,
            device_wrap,
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    st.apply_entry(add_entry.clone(), None).unwrap();
    client
        .append_entry(&sk_owner, &fx.group_id, &add_entry, None, &[])
        .await
        .unwrap();

    // 1. Even with `auto_handle_recovery = true`, inspect_pen_pending_approvals MUST NOT silently
    //    auto-backfill without SAS! It MUST surface PendingRequestItem::AddOwnBackfill.
    let inspected = inspect_pen_pending_approvals(
        &fx.state_dir,
        true,
        "farm",
        true,
        &unlock_cache,
    )
    .await
    .unwrap();
    store.reload().unwrap();
    assert!(
        !store
            .get_pen(&fx.group_id)
            .unwrap()
            .directory
            .as_ref()
            .unwrap()
            .members
            .contains_key(&knocked.device_pubkey),
        "inspect_pen_pending_approvals(auto_handle_recovery=true) MUST NOT auto-backfill without SAS"
    );
    let pending = inspected.into_pen_pending_approvals(crate::ops::unix_now_secs());
    let (door_id_hex, knock_id, sas_code, fp) = match pending.items.as_slice() {
        [
            PendingRequestItem::AddOwnBackfill {
                door_id_hex,
                knock_id,
                handle,
                device_name,
                fingerprint,
                sas_code,
            },
        ] => {
            assert_eq!(handle, "owner");
            assert_eq!(device_name, "owner-backfill-box");
            assert_eq!(sas_code, &knocked.sas);
            (
                door_id_hex.clone(),
                knock_id.clone(),
                sas_code.clone(),
                fingerprint.clone(),
            )
        }
        other => panic!("expected sole AddOwnBackfill item, got {other:?}"),
    };

    // 2. Modal confirmation evaluator rejects empty, 'y', and wrong 6-digit SAS, accepts exact SAS.
    let modal = ModalState::ApproveOwnDeviceBackfill {
        pen_slug: "farm".to_owned(),
        door_id_hex: door_id_hex.clone(),
        knock_id: knock_id.clone(),
        handle: "owner".to_owned(),
        device_name: "owner-backfill-box".to_owned(),
        fingerprint: fp,
        sas_code: sas_code.clone(),
        input: ModalInput::default(),
        error: None,
    };
    assert!(modal.is_confirmation());
    assert!(matches!(
        evaluate_modal_confirmation(&modal, ""),
        ModalConfirmDecision::Invalid(_)
    ));
    assert!(matches!(
        evaluate_modal_confirmation(&modal, "y"),
        ModalConfirmDecision::Invalid(_)
    ));
    let wrong_sas = if sas_code == "000-000" {
        "999-999"
    } else {
        "000-000"
    };
    assert!(matches!(
        evaluate_modal_confirmation(&modal, wrong_sas),
        ModalConfirmDecision::Invalid(_)
    ));
    assert_eq!(
        evaluate_modal_confirmation(&modal, "n"),
        ModalConfirmDecision::Declined
    );
    assert_eq!(
        evaluate_modal_confirmation(&modal, &sas_code),
        ModalConfirmDecision::Confirmed
    );
    let compact_sas = sas_code.replace('-', "");
    assert_eq!(
        evaluate_modal_confirmation(&modal, &compact_sas),
        ModalConfirmDecision::Confirmed
    );

    // 3. Direct commit with wrong SAS MUST fail closed without modifying directory.
    let bad_err = commit_pobox_add_own_backfill(
        &fx.state_dir,
        true,
        "farm",
        &door_id_hex,
        &knock_id,
        wrong_sas,
        &unlock_cache,
    )
    .await
    .expect_err("commit_pobox_add_own_backfill with wrong SAS must fail closed");
    assert!(bad_err.to_string().contains("verification code mismatch"));
    store.reload().unwrap();
    assert!(
        !store
            .get_pen(&fx.group_id)
            .unwrap()
            .directory
            .as_ref()
            .unwrap()
            .members
            .contains_key(&knocked.device_pubkey)
    );

    // 4. Commit via execute_commit_own_device_backfill with exact matching SAS MUST succeed,
    //    inherit Phase-B mid_owner, preserve retired_handles, and ack the drop!
    let report = execute_commit_own_device_backfill(
        ctx,
        "farm".to_owned(),
        door_id_hex,
        knock_id,
        "owner".to_owned(),
        "owner-backfill-box".to_owned(),
        sas_code,
    )
    .await;
    assert!(
        report
            .logs
            .iter()
            .any(|(lvl, msg)| *lvl == LogLevel::Ok && msg.contains("owner-backfill-box")),
        "expected Ok backfill log, got: {:?}",
        report.logs
    );

    store.reload().unwrap();
    let dir_after = store
        .get_pen(&fx.group_id)
        .unwrap()
        .directory
        .clone()
        .unwrap();
    let prof = dir_after
        .members
        .get(&knocked.device_pubkey)
        .expect("backfilled device must exist in directory");
    assert_eq!(prof.handle, "owner");
    assert_eq!(prof.device_name, "owner-backfill-box");
    assert_eq!(prof.member_id, Some(mid_owner));
    assert_eq!(dir_after.retired_handles.get("former"), Some(&mid_former));
    dir_after.validate_display_fields().unwrap();
}

#[test]
fn vt100_incoming_send_offer_populates_panel4_badges_bell_and_clears_on_decline_or_expiry() {
    let cfg = Vt100Config {
        bell_on_message: true,
        ..Vt100Config::default()
    };
    let base_snap = sample_populated_state().snapshot;
    let mut state = TuiState::new_with_config(Some("homepen".to_owned()), base_snap, cfg);
    let theme = Theme::amber();
    let now = Instant::now();
    let future_exp = crate::ops::unix_now_secs() + 295;

    assert_eq!(state.pending_count_for_pen("homepen"), 0);
    assert!(!state.take_pending_bell());

    // 1. Live `DaemonEvent::TransferOfferReceived` from `@bob/nas-box` populates `[SND]` row,
    //    increments `pending_count_for_pen`, lights up top-bar `[1 PENDING]` badge at 80x24,
    //    and rings terminal bell!
    state.apply_daemon_transfer_event_with(
        crate::daemon::DaemonEvent::TransferOfferReceived {
            pen: "homepen".to_owned(),
            group_id: "11".repeat(32),
            transfer_id: "9f3a1c8e00112233445566778899aabb".to_owned(),
            sender_peer_id: "bb".repeat(32),
            kind: "file".to_owned(),
            root_name: "report.pdf".to_owned(),
            file_count: 1,
            total_bytes: 4 * 1024 * 1024 + 204_800,
            expires_at_unix: future_exp,
        },
        |name, _| {
            (
                format!("~/Downloads/{name}"),
                Some(std::path::PathBuf::from("/tmp/downloads")),
                None,
            )
        },
        now,
    );

    assert_eq!(state.pending_count_for_pen("homepen"), 1);
    assert!(
        state.take_pending_bell(),
        "new TransferOfferReceived on unmuted pen with bell_on_message=true must ring bell"
    );
    assert!(
        !state.take_pending_bell(),
        "pending bell must clear after take_pending_bell()"
    );

    state.focus = FocusPanel::DoorsRequests;
    let buf_80x24 = render_to_terminal(80, 24, &state, &theme);
    let text = buffer_text(&buf_80x24);
    assert!(
        text.contains("[1 PENDING]"),
        "top bar must show [1 PENDING] at 80x24, got:\n{text}"
    );
    assert!(
        text.contains("[SND]"),
        "Panel [4] must render [SND] tag, got:\n{text}"
    );
    assert!(
        text.contains("@bob/nas-box") && text.contains("report.pdf"),
        "Panel [4] must show resolved sender and root_name, got:\n{text}"
    );
    assert!(
        text.contains("homepen (1)"),
        "Panel [1] must show (1) pending badge on pen row, got:\n{text}"
    );

    // 2. Muted pen suppresses bell on new `TransferOfferReceived`.
    state.config.muted_pens.push("homepen".to_owned());
    state.apply_daemon_transfer_event_with(
        crate::daemon::DaemonEvent::TransferOfferReceived {
            pen: "homepen".to_owned(),
            group_id: "11".repeat(32),
            transfer_id: "aa22bb4400112233445566778899ccdd".to_owned(),
            sender_peer_id: "bb".repeat(32),
            kind: "folder".to_owned(),
            root_name: "photos".to_owned(),
            file_count: 12,
            total_bytes: 25 * 1024 * 1024,
            expires_at_unix: future_exp,
        },
        |name, _| {
            (
                format!("~/Downloads/{name}"),
                Some(std::path::PathBuf::from("/tmp/downloads")),
                None,
            )
        },
        now,
    );
    assert_eq!(state.pending_count_for_pen("homepen"), 2);
    assert!(
        !state.take_pending_bell(),
        "muted pen must suppress bell on incoming send offer"
    );

    // 3. `TransferDeclined` removes the declined offer cleanly and updates count.
    state.apply_daemon_transfer_event_with(
        crate::daemon::DaemonEvent::TransferDeclined {
            pen: "homepen".to_owned(),
            group_id: "11".repeat(32),
            transfer_id: "9f3a1c8e00112233445566778899aabb".to_owned(),
            direction: "inbound".to_owned(),
            reason: "user_declined".to_owned(),
        },
        |name, _| (name.to_owned(), None, None),
        now,
    );
    assert_eq!(state.pending_count_for_pen("homepen"), 1);

    // 4. Local TTL expiry prune removes expired offers cleanly.
    state.prune_expired_incoming_sends(future_exp + 1);
    assert_eq!(state.pending_count_for_pen("homepen"), 0);

    // 5. `sync_incoming_send_offers_with`: initial hydration (`ring_on_new = false`) does NOT
    //    ring bell; subsequent reconnect (`ring_on_new = true`) rings bell for newly added offer.
    state.config.muted_pens.clear();
    let offer_summary = crate::send::PendingOfferSummary {
        pen_slug: "homepen".to_owned(),
        group_id: "11".repeat(32),
        transfer_id: "1234567800112233445566778899aabb".to_owned(),
        sender_peer_id: "bb".repeat(32),
        sender_handle: Some("bob".to_owned()),
        sender_device_name: Some("nas-box".to_owned()),
        sender_fingerprint: "BBBB-BBBB".to_owned(),
        kind: "file".to_owned(),
        root_name: "notes.txt".to_owned(),
        file_count: 1,
        empty_dir_count: 0,
        total_bytes: 512,
        expires_at_unix: future_exp,
        remaining_ttl_secs: 295,
    };
    state.sync_incoming_send_offers_with(
        vec![offer_summary.clone()],
        false,
        |name, _| (format!("~/Downloads/{name}"), None, None),
        now,
    );
    assert_eq!(state.pending_count_for_pen("homepen"), 1);
    assert!(
        !state.take_pending_bell(),
        "initial ReceiveList hydration must not ring bell"
    );

    let mut second_summary = offer_summary.clone();
    second_summary.transfer_id = "abcdef0100112233445566778899aabb".to_owned();
    second_summary.root_name = "deck.pdf".to_owned();
    state.sync_incoming_send_offers_with(
        vec![offer_summary, second_summary],
        true,
        |name, _| (format!("~/Downloads/{name}"), None, None),
        now,
    );
    assert_eq!(state.pending_count_for_pen("homepen"), 2);
    assert!(
        state.take_pending_bell(),
        "reconnect ReceiveList sync with new offer must ring bell"
    );
}

#[test]
fn vt100_accept_incoming_send_modal_confirmation_debounce_keys_sanitization_and_osc8_clear() {
    let mut state = sample_populated_state();
    let theme = Theme::amber();
    let t0 = Instant::now();
    let future_exp = crate::ops::unix_now_secs() + 280;

    // Seed an incoming folder offer with hostile ANSI CSI/OSC + BiDi override chars to verify
    // zero raw escapes ever reach terminal buffer cells.
    let hostile_name = "proj\x1b[31m\x1b]8;;https://evil.test\x07\u{202E}txt";
    state.apply_daemon_transfer_event_with(
        crate::daemon::DaemonEvent::TransferOfferReceived {
            pen: "homepen".to_owned(),
            group_id: "11".repeat(32),
            transfer_id: "9f3a1c8e00112233445566778899aabb".to_owned(),
            sender_peer_id: "bb".repeat(32),
            kind: "folder".to_owned(),
            root_name: hostile_name.to_owned(),
            file_count: 7,
            total_bytes: 18 * 1024 * 1024,
            expires_at_unix: future_exp,
        },
        |name, _| {
            (
                format!(
                    "~/Downloads/{} (1) (existing folder kept)",
                    sanitize_single_line(name)
                ),
                Some(std::path::PathBuf::from("/tmp/validated-downloads")),
                None,
            )
        },
        t0,
    );

    // Focus [4] Doors & Requests and select the [SND] row (row 1 after NoDoor).
    state.focus = FocusPanel::DoorsRequests;
    let keys = state.door_panel_keys();
    state
        .panel_state_mut(FocusPanel::DoorsRequests)
        .select_index(1, &keys);

    // Press Enter -> opens ModalState::AcceptIncomingSend.
    let open_act = handle_key_event_at(
        &mut state,
        KeyCode::Enter,
        KeyModifiers::NONE,
        KeyEventKind::Press,
        t0,
    );
    assert_eq!(open_act, KeyAction::None);
    let modal = state
        .modal
        .as_ref()
        .expect("Enter on [SND] row must open AcceptIncomingSend modal");
    assert!(
        matches!(modal, ModalState::AcceptIncomingSend { .. }),
        "expected AcceptIncomingSend modal, got {modal:?}"
    );
    assert!(
        modal.is_confirmation(),
        "AcceptIncomingSend MUST return is_confirmation() == true"
    );
    assert!(
        state.modal.as_mut().unwrap().active_input_mut().is_none(),
        "AcceptIncomingSend MUST be strictly zero-text-input"
    );

    // Render at 80x24: verify OSC 8 cleared, zero raw ESC/BiDi, sanitized fields, and exact footer hint!
    let (buf, out) = render_with_output_to_terminal_at(80, 24, &state, &theme, t0 + Duration::from_secs(1));
    assert!(
        out.links.is_empty(),
        "OSC 8 hyperlinks MUST be cleared while AcceptIncomingSend modal is open"
    );
    let text = buffer_text(&buf);
    assert!(
        !text.contains('\x1b') && !text.contains('\u{202E}'),
        "rendered modal must strip ANSI escapes and BiDi overrides, got:\n{text}"
    );
    assert!(text.contains("@bob/nas-box"));
    assert!(text.contains("Folder (7 file(s)"));
    assert!(text.contains("existing folder kept"));
    assert!(
        text.contains("Different folder? Press Esc and run: hogman receive 9f3a1c8e --dir <path>"),
        "modal must display exact @marketing #6270 CLI --dir footer hint, got:\n{text}"
    );

    // 1. 500ms Enter debounce: Enter at t0 + 100ms MUST be rejected!
    let too_fast = handle_key_event_at(
        &mut state,
        KeyCode::Enter,
        KeyModifiers::NONE,
        KeyEventKind::Press,
        t0 + Duration::from_millis(100),
    );
    assert_eq!(too_fast, KeyAction::None);
    assert!(
        state.modal.is_some(),
        "Enter inside 500ms debounce must keep modal open"
    );

    // 2. KeyEventKind::Repeat MUST be rejected even after 500ms!
    let repeat_enter = handle_key_event_at(
        &mut state,
        KeyCode::Enter,
        KeyModifiers::NONE,
        KeyEventKind::Repeat,
        t0 + Duration::from_millis(700),
    );
    assert_eq!(repeat_enter, KeyAction::None);
    assert!(state.modal.is_some());

    // 3. Bracketed paste MUST be rejected while confirmation modal is open!
    handle_paste_event(&mut state, "y\n");
    assert!(state.modal.is_some());

    // 3b. Windows RapidBurstPasteGuard MUST block queued rapid-burst Enter on AcceptIncomingSend!
    let mut burst_guard = RapidBurstPasteGuard::default();
    let t_burst = t0 + Duration::from_millis(710);
    let _ = handle_key_event_with_burst_guard_at(
        &mut state,
        &mut burst_guard,
        KeyCode::Char('y'),
        KeyModifiers::NONE,
        KeyEventKind::Press,
        t_burst,
    );
    let burst_enter = handle_key_event_with_burst_guard_at(
        &mut state,
        &mut burst_guard,
        KeyCode::Enter,
        KeyModifiers::NONE,
        KeyEventKind::Press,
        t_burst + Duration::from_millis(5),
    );
    assert_eq!(burst_enter, KeyAction::None);
    assert!(
        state.modal.is_some(),
        "rapid-burst pasted Enter must be blocked on AcceptIncomingSend"
    );

    // 4. Esc dismisses modal while LEAVING the offer pending in [4] Doors & Requests!
    let esc_act = handle_key_event_at(
        &mut state,
        KeyCode::Esc,
        KeyModifiers::NONE,
        KeyEventKind::Press,
        t0 + Duration::from_millis(750),
    );
    assert_eq!(esc_act, KeyAction::None);
    assert!(state.modal.is_none());
    assert_eq!(
        state.pending_count_for_pen("homepen"),
        1,
        "Esc must leave incoming send offer pending in Panel [4]"
    );

    // 5. Re-open and press `d` -> dispatches KeyAction::DeclineIncomingSend!
    let t1 = t0 + Duration::from_secs(2);
    handle_key_event_at(
        &mut state,
        KeyCode::Char('a'),
        KeyModifiers::NONE,
        KeyEventKind::Press,
        t1,
    );
    assert!(matches!(state.modal, Some(ModalState::AcceptIncomingSend { .. })));
    let decline_act = handle_key_event_at(
        &mut state,
        KeyCode::Char('d'),
        KeyModifiers::NONE,
        KeyEventKind::Press,
        t1 + Duration::from_millis(100),
    );
    assert!(matches!(
        decline_act,
        KeyAction::DeclineIncomingSend {
            ref transfer_id_hex,
            ..
        } if transfer_id_hex == "9f3a1c8e00112233445566778899aabb"
    ));
    assert!(state.modal.is_none());

    // 6. Re-open and press Enter AFTER 500ms debounce -> dispatches KeyAction::AcceptIncomingSend!
    let t2 = t1 + Duration::from_secs(2);
    handle_key_event_at(
        &mut state,
        KeyCode::Enter,
        KeyModifiers::NONE,
        KeyEventKind::Press,
        t2,
    );
    let accept_act = handle_key_event_at(
        &mut state,
        KeyCode::Enter,
        KeyModifiers::NONE,
        KeyEventKind::Press,
        t2 + CONFIRM_ENTER_DEBOUNCE + Duration::from_millis(50),
    );
    assert_eq!(
        accept_act,
        KeyAction::AcceptIncomingSend {
            pen_slug: "homepen".to_owned(),
            group_id_hex: "11".repeat(32),
            transfer_id_hex: "9f3a1c8e00112233445566778899aabb".to_owned(),
            dest_dir: std::path::PathBuf::from("/tmp/validated-downloads"),
            root_name: hostile_name.to_owned(),
            peer_label: "@bob/nas-box".to_owned(),
        }
    );
    assert!(state.modal.is_none());

    // 7. Unavailable destination (`dest_dir: None`) blocks Enter safely and keeps modal open.
    state.open_modal_at(
        ModalState::AcceptIncomingSend {
            pen_slug: "homepen".to_owned(),
            group_id_hex: "11".repeat(32),
            transfer_id_hex: "9f3a1c8e00112233445566778899aabb".to_owned(),
            short_id: "9f3a1c8e".to_owned(),
            sender_handle: "bob".to_owned(),
            sender_device: "nas-box".to_owned(),
            sender_fingerprint: "BBBB-BBBB".to_owned(),
            root_name: "report.pdf".to_owned(),
            kind: "file".to_owned(),
            file_count: 1,
            total_bytes: 1024,
            dest_preview: "~/Downloads/report.pdf (unavailable)".to_owned(),
            dest_dir: None,
            dest_error: Some("Default download directory ~/Downloads does not exist".to_owned()),
            expires_at_unix: future_exp,
            error: None,
        },
        t2,
    );
    let blocked_act = handle_key_event_at(
        &mut state,
        KeyCode::Enter,
        KeyModifiers::NONE,
        KeyEventKind::Press,
        t2 + CONFIRM_ENTER_DEBOUNCE + Duration::from_millis(50),
    );
    assert_eq!(blocked_act, KeyAction::None);
    assert!(
        state.modal.is_some(),
        "unavailable ~/Downloads must refuse Enter without closing modal"
    );
}

#[test]
fn vt100_transfer_progress_completion_failure_and_cancel_update_ui_cleanly() {
    let mut state = sample_populated_state();
    let theme = Theme::amber();
    let now = Instant::now();
    let future_exp = crate::ops::unix_now_secs() + 300;
    let tid = "deadbeef00112233445566778899aabb".to_owned();

    // 1. Offer arrives -> pending count 1.
    state.apply_daemon_transfer_event_with(
        crate::daemon::DaemonEvent::TransferOfferReceived {
            pen: "homepen".to_owned(),
            group_id: "11".repeat(32),
            transfer_id: tid.clone(),
            sender_peer_id: "bb".repeat(32),
            kind: "file".to_owned(),
            root_name: "movie.mkv".to_owned(),
            file_count: 1,
            total_bytes: 100 * 1024 * 1024,
            expires_at_unix: future_exp,
        },
        |name, _| (format!("~/Downloads/{name}"), None, None),
        now,
    );
    assert_eq!(state.pending_count_for_pen("homepen"), 1);

    // 2. `TransferProgress` transitions offer out of pending and into active_transfers (50%)!
    state.apply_daemon_transfer_event_with(
        crate::daemon::DaemonEvent::TransferProgress {
            pen: "homepen".to_owned(),
            group_id: "11".repeat(32),
            transfer_id: tid.clone(),
            direction: "inbound".to_owned(),
            files_done: 0,
            file_count: 1,
            bytes_done: 50 * 1024 * 1024,
            total_bytes: 100 * 1024 * 1024,
        },
        |name, _| (name.to_owned(), None, None),
        now,
    );
    assert_eq!(state.pending_count_for_pen("homepen"), 0);
    assert_eq!(state.active_transfers.len(), 1);
    assert_eq!(state.active_transfers[0].percent(), 50);

    // Render with [4] focused on [XFR] row -> shows [XFR 50%] in top bar, [XFR] row, and progress bar!
    state.focus = FocusPanel::DoorsRequests;
    let keys = state.door_panel_keys();
    state
        .panel_state_mut(FocusPanel::DoorsRequests)
        .select_index(1, &keys);
    let rendered = buffer_text(&render_to_terminal(100, 26, &state, &theme));
    assert!(
        rendered.contains("[XFR 50%]"),
        "top bar must show [XFR 50%] progress badge, got:\n{rendered}"
    );
    assert!(
        rendered.contains("[XFR]") && rendered.contains("movie.mkv"),
        "Panel [4] and Details must show active transfer progress, got:\n{rendered}"
    );
    assert!(
        rendered.contains("50.0 MiB / 100.0 MiB"),
        "Details pane must show formatted transferred/total bytes, got:\n{rendered}"
    );

    // Pressing `c` on the selected inbound [XFR] row returns CancelActiveTransfer!
    let cancel_act = handle_key_event_at(
        &mut state,
        KeyCode::Char('c'),
        KeyModifiers::NONE,
        KeyEventKind::Press,
        now,
    );
    assert_eq!(
        cancel_act,
        KeyAction::CancelActiveTransfer {
            transfer_id_hex: tid.clone(),
            root_name: "movie.mkv".to_owned(),
        }
    );

    // 3. `TransferIpcStreamEvent::Completed` + broadcast `DaemonEvent::TransferCompleted`
    //    clears active transfer and deduplicates logs/toasts!
    let logs_before = state.log_lines.len();
    state.apply_transfer_ipc_stream_event(
        "homepen",
        &"11".repeat(32),
        &tid,
        crate::send::TransferIpcStreamEvent::Completed {
            transfer_id: tid.clone(),
            files_verified: 1,
            bytes_verified: 100 * 1024 * 1024,
            saved_path: Some(std::path::PathBuf::from("/tmp/downloads/movie (1).mkv")),
            collided: true,
        },
        now,
    );
    assert!(state.active_transfers.is_empty());
    assert_eq!(state.log_lines.len(), logs_before + 1);
    assert!(state.log_lines.last().unwrap().text.contains("existing kept"));

    // Subsequent broadcast `TransferCompleted` for same ID MUST NOT duplicate the log entry!
    state.apply_daemon_transfer_event_with(
        crate::daemon::DaemonEvent::TransferCompleted {
            pen: "homepen".to_owned(),
            group_id: "11".repeat(32),
            transfer_id: tid.clone(),
            direction: "inbound".to_owned(),
            files_verified: 1,
            bytes_verified: 100 * 1024 * 1024,
        },
        |name, _| (name.to_owned(), None, None),
        now,
    );
    assert_eq!(
        state.log_lines.len(),
        logs_before + 1,
        "duplicate broadcast TransferCompleted must be deduplicated"
    );

    // 4. `TransferFailed` clears active transfer + open modal and records error log cleanly.
    let tid2 = "cafebabe00112233445566778899aabb".to_owned();
    state.apply_daemon_transfer_event_with(
        crate::daemon::DaemonEvent::TransferOfferReceived {
            pen: "homepen".to_owned(),
            group_id: "11".repeat(32),
            transfer_id: tid2.clone(),
            sender_peer_id: "bb".repeat(32),
            kind: "file".to_owned(),
            root_name: "corrupt.bin".to_owned(),
            file_count: 1,
            total_bytes: 8192,
            expires_at_unix: future_exp,
        },
        |name, _| (format!("~/Downloads/{name}"), None, None),
        now,
    );
    state.open_modal_at(
        ModalState::AcceptIncomingSend {
            pen_slug: "homepen".to_owned(),
            group_id_hex: "11".repeat(32),
            transfer_id_hex: tid2.clone(),
            short_id: "cafebabe".to_owned(),
            sender_handle: "bob".to_owned(),
            sender_device: "nas-box".to_owned(),
            sender_fingerprint: "BBBB-BBBB".to_owned(),
            root_name: "corrupt.bin".to_owned(),
            kind: "file".to_owned(),
            file_count: 1,
            total_bytes: 8192,
            dest_preview: "~/Downloads/corrupt.bin".to_owned(),
            dest_dir: None,
            dest_error: None,
            expires_at_unix: future_exp,
            error: None,
        },
        now,
    );
    state.apply_daemon_transfer_event_with(
        crate::daemon::DaemonEvent::TransferFailed {
            pen: "homepen".to_owned(),
            group_id: "11".repeat(32),
            transfer_id: tid2,
            direction: "inbound".to_owned(),
            reason: "direct_loss".to_owned(),
        },
        |name, _| (name.to_owned(), None, None),
        now,
    );
    assert_eq!(state.pending_count_for_pen("homepen"), 0);
    assert!(state.active_transfers.is_empty());
    assert!(
        state.modal.is_none(),
        "TransferFailed must close matching AcceptIncomingSend modal"
    );
    assert!(
        state
            .log_lines
            .last()
            .is_some_and(|l| l.level == LogLevel::Error && l.text.contains("direct_loss"))
    );
}

#[test]
fn v0215_vt100_whole_member_kick_modal_host_escalation_render_and_lifecycle_toctou() {
    let t0 = Instant::now();
    let t_ready = t0 + CONFIRM_ENTER_DEBOUNCE;
    let theme = Theme::amber();

    // Build populated state where `@bob` has 1 non-host + 1 `[HOST]` device and `@carol` has 2 non-host devices.
    let mut state = sample_populated_state();
    state.snapshot.dashboard.pens[0].members.push(AdminMemberView {
        handle: "bob".to_owned(),
        device_name: "bob-laptop".to_owned(),
        device_pubkey_hex: "b2".repeat(32),
        is_host: false,
        fingerprint: "B2B2-B2B2-B2B2-B2B2".to_owned(),
        is_this_device: false,
        is_owner_handle: false,
        active_cert_grant_expires_at_unix: None,
        auto_renew_enabled: false,
        share_count: 0,
        stream_service_count: 0,
    });
    state.snapshot.dashboard.pens[0].members.push(AdminMemberView {
        handle: "carol".to_owned(),
        device_name: "carol-tablet".to_owned(),
        device_pubkey_hex: "d2".repeat(32),
        is_host: false,
        fingerprint: "D2D2-D2D2-D2D2-D2D2".to_owned(),
        is_this_device: false,
        is_owner_handle: false,
        active_cert_grant_expires_at_unix: None,
        auto_renew_enabled: false,
        share_count: 0,
        stream_service_count: 0,
    });
    state.sync_all_panel_selections();
    state.focus = FocusPanel::Members;

    // 1. Pressing `x` on owner-handle member row `@alice` refuses whole-member kick!
    let _ = press(&mut state, KeyCode::Char('x'), t0);
    assert!(state.modal.is_none());
    assert!(
        state
            .log_lines
            .iter()
            .any(|l| l.text.contains("Cannot kick owner handle as a whole"))
    );

    // 2. Pressing `x` on `@bob` (has `[HOST]` device `nas-box` + non-host `bob-laptop`) opens
    //    `ModalState::KickMember` with `require_exact_kick = true` and both pubkeys!
    let _ = press(&mut state, KeyCode::Char('j'), t0); // @bob
    let _ = press(&mut state, KeyCode::Char('x'), t0);
    assert!(matches!(
        state.modal,
        Some(ModalState::KickMember {
            ref handle,
            ref devices,
            ref expected_pks,
            require_exact_kick: true,
            ..
        }) if handle == "bob" && devices.len() == 2 && expected_pks.len() == 2
    ));

    // Render check at 120x36: modal displays handle, count, both devices, [HOST], and prompt with cursor!
    let (term, out) = render_with_output_to_terminal_at(120, 36, &state, &theme, t_ready);
    let text = buffer_text(&term);
    assert!(text.contains("Kick (Revoke) Member"), "rendered:\n{text}");
    assert!(text.contains("@bob (2 active devices)"), "rendered:\n{text}");
    assert!(text.contains("bob-laptop"), "rendered:\n{text}");
    assert!(text.contains("nas-box"), "rendered:\n{text}");
    assert!(text.contains("[HOST]"), "rendered:\n{text}");
    let pos = out.cursor_pos.expect("visible cursor on KickMember input");
    let rows = buffer_rows(&term);
    assert!(
        rows[usize::from(pos.y)].contains("Type exact KICK + Enter:"),
        "cursor row mismatch: {:?}",
        rows[usize::from(pos.y)]
    );

    // Confirmation hardening: bracketed paste, Repeat, `y`, lowercase `kick`, and <500ms debounce ALL rejected!
    handle_paste_event(&mut state, "KICK");
    if let Some(ModalState::KickMember { ref input, .. }) = state.modal {
        assert!(input.text.is_empty(), "paste must be blocked in KickMember");
    }
    let _ = handle_key_event_at(
        &mut state,
        KeyCode::Char('K'),
        KeyModifiers::NONE,
        KeyEventKind::Repeat,
        t_ready,
    );
    if let Some(ModalState::KickMember { ref input, .. }) = state.modal {
        assert!(input.text.is_empty(), "Repeat must be blocked in KickMember");
    }
    assert!(matches!(
        evaluate_modal_confirmation(state.modal.as_ref().unwrap(), "y"),
        ModalConfirmDecision::Invalid(_)
    ));
    assert!(matches!(
        evaluate_modal_confirmation(state.modal.as_ref().unwrap(), "kick"),
        ModalConfirmDecision::Invalid(_)
    ));
    type_str(&mut state, "KICK", t0 + Duration::from_millis(100));
    assert_eq!(
        press(&mut state, KeyCode::Enter, t0 + Duration::from_millis(200)),
        KeyAction::None,
        "Enter < 500ms must be debounced on KickMember"
    );

    // Real Enter >= 500ms with exact `KICK` emits `KeyAction::KickMember` with both pubkeys!
    let bob_act = press(&mut state, KeyCode::Enter, t_ready);
    match bob_act {
        KeyAction::KickMember {
            pen_slug,
            handle,
            expected_pks,
        } => {
            assert_eq!(pen_slug, "homepen");
            assert_eq!(handle, "bob");
            let pk_set: std::collections::BTreeSet<String> =
                expected_pks.iter().map(|pk| pk.to_hex()).collect();
            assert_eq!(
                pk_set,
                std::collections::BTreeSet::from(["bb".repeat(32), "b2".repeat(32)])
            );
        }
        other => panic!("expected KeyAction::KickMember, got {other:?}"),
    }

    // 3. Pressing `x` on `@carol` (2 non-host devices) opens `KickMember` with `require_exact_kick = false`!
    let _ = press(&mut state, KeyCode::Char('j'), t_ready); // @carol
    let _ = press(&mut state, KeyCode::Char('x'), t_ready);
    assert!(matches!(
        state.modal,
        Some(ModalState::KickMember {
            ref handle,
            ref devices,
            require_exact_kick: false,
            ..
        }) if handle == "carol" && devices.len() == 2
    ));
    type_str(&mut state, "y", t_ready + CONFIRM_ENTER_DEBOUNCE);
    assert!(matches!(
        press(&mut state, KeyCode::Enter, t_ready + CONFIRM_ENTER_DEBOUNCE),
        KeyAction::KickMember { ref handle, ref expected_pks, .. }
            if handle == "carol" && expected_pks.len() == 2
    ));

    // 4. Lifecycle TOCTOU: pen turning `pending_delete` while `KickMember` modal is open fails closed!
    let _ = press(&mut state, KeyCode::Char('x'), t_ready);
    assert!(matches!(state.modal, Some(ModalState::KickMember { .. })));
    state.snapshot.dashboard.pens[0].status = "pending_delete".to_owned();
    type_str(&mut state, "y", t_ready + CONFIRM_ENTER_DEBOUNCE);
    assert_eq!(
        press(&mut state, KeyCode::Enter, t_ready + CONFIRM_ENTER_DEBOUNCE),
        KeyAction::None,
        "KickMember MUST fail closed when pen transitions to pending_delete"
    );
    assert!(state.modal.is_none());
}

#[tokio::test]
async fn v0215_vt100_execute_kick_member_atomic_and_toctou_drift_abort() {
    use super::commands::execute_kick_member;
    use super::pobox_door::PoboxDoorController;

    let fx = setup_pobox_tui_fixture("kick-member-e2e").await;
    let member_ctx = CommandContext {
        state_dir: fx.member_state_dir.clone(),
        using_default_state_dir: false,
        allow_insecure_http: true,
        config: crate::config::HogmanConfig::default(),
        owner_unlock_cache: std::sync::Arc::new(crate::state::OwnerUnlockCache::new()),
    };
    let owner_ctx = CommandContext {
        state_dir: fx.state_dir.clone(),
        using_default_state_dir: false,
        allow_insecure_http: true,
        config: crate::config::HogmanConfig::default(),
        owner_unlock_cache: std::sync::Arc::new(crate::state::OwnerUnlockCache::new()),
    };

    // Snapshot alice's initial single device pubkey (`alice_pk1`).
    let snap_initial = load_tui_snapshot(&fx.state_dir, false, &owner_ctx.config).await;
    let alice_pk1_hex = snap_initial.dashboard.pens[0]
        .members
        .iter()
        .find(|m| m.handle == "alice")
        .expect("alice initial device")
        .device_pubkey_hex
        .clone();
    let alice_pk1 = hogman_dag::Ed25519PublicKey::from_hex(&alice_pk1_hex).unwrap();

    // Enroll a 2nd device (`alice-phone`) under `alice` via AddOwnDevice + owner approval.
    let mut mem_door = PoboxDoorController::new(fx.member_state_dir.clone(), true)
        .with_poll_interval(Duration::from_millis(25));
    let opened = mem_door.open("farm", 3600, 1, true).await.unwrap();
    let phone = submit_test_join_knock(
        &fx.registry_url,
        &opened.door_code,
        "ignored",
        "alice-phone",
        false,
    )
    .await;
    let mem_inspect = execute_refresh_approvals(member_ctx.clone(), "farm".to_owned(), false).await;
    let (_, mem_approvals) = mem_inspect.updated_approvals.expect("member approvals");
    let phone_knock_id = match mem_approvals.items.as_slice() {
        [PendingRequestItem::AddOwnDrop { knock_id, .. }] => knock_id.clone(),
        other => panic!("expected AddOwnDrop, got {other:?}"),
    };
    let _ = execute_commit_add_own_forward(
        member_ctx,
        "farm".to_owned(),
        opened.window_id_hex,
        phone_knock_id,
        false,
    )
    .await;
    let owner_inspect =
        execute_refresh_approvals(owner_ctx.clone(), "farm".to_owned(), false).await;
    let (_, owner_approvals) = owner_inspect.updated_approvals.expect("owner approvals");
    let msg_id_hex = match owner_approvals.items.as_slice() {
        [PendingRequestItem::OwnerDeviceAdd { msg_id_hex, .. }] => msg_id_hex.clone(),
        other => panic!("expected OwnerDeviceAdd, got {other:?}"),
    };
    let _ =
        execute_commit_owner_device_add(owner_ctx.clone(), "farm".to_owned(), msg_id_hex, false)
            .await;
    let alice_pk2 = phone.device_pubkey;

    // 1. Stale `execute_kick_member` (1 expected pk when alice now has 2 active devices) MUST abort TOCTOU!
    let entries_before = fx.mock.lock().unwrap().entries.len();
    let drift_rep = execute_kick_member(
        owner_ctx.clone(),
        "farm".to_owned(),
        "alice".to_owned(),
        vec![alice_pk1],
    )
    .await;
    assert!(
        drift_rep
            .logs
            .iter()
            .any(|(lvl, msg)| *lvl == LogLevel::Error && msg.contains("changed while awaiting confirmation")),
        "expected TOCTOU drift error in execute_kick_member, got: {:?}",
        drift_rep.logs
    );
    assert_eq!(
        fx.mock.lock().unwrap().entries.len(),
        entries_before,
        "TOCTOU abort must not append RevokeDevice"
    );

    // 2. Exact 2-device `execute_kick_member` atomically revokes BOTH of alice's devices in ONE op!
    let ok_rep = execute_kick_member(
        owner_ctx.clone(),
        "farm".to_owned(),
        "alice".to_owned(),
        vec![alice_pk1, alice_pk2],
    )
    .await;
    assert!(
        ok_rep
            .logs
            .iter()
            .any(|(lvl, msg)| *lvl == LogLevel::Ok && msg.contains("Revoked @alice (2 devices)")),
        "expected atomic 2-device revoke log, got: {:?}",
        ok_rep.logs
    );
    assert_eq!(
        fx.mock.lock().unwrap().entries.len(),
        entries_before + 1,
        "whole-member kick must append exactly ONE RevokeDevice entry"
    );
}

#[tokio::test]
async fn v0215_vt100_member_restore_modal_warning_handle_confirmation_cancel_and_expiry() {
    use super::pobox_door::{PoboxDoorController, inspect_pen_pending_approvals};
    use crate::ops::{cancel_restore_member, kick_devices, restore_member};
    use crate::state::PendingMemberRestore;

    let fx = setup_pobox_tui_fixture("member-restore-vt100").await;
    let unlock_cache = std::sync::Arc::new(crate::state::OwnerUnlockCache::new());
    let theme = Theme::amber();

    // Upgrade fixture pen to Phase-B so kick retires `alice` into `retired_handles`.
    {
        let mut st = crate::state::ClientStore::open(fx.state_dir.clone()).unwrap();
        let kc = crate::state::open_device_keychains(&fx.state_dir).unwrap();
        crate::ops::upgrade_pen_format(&mut st, &kc, "farm", false, true)
            .await
            .unwrap();
    }

    // 1. Enroll `carol`, record her `member_id`, then kick her -> retires `("carol", carol_mid)`.
    let mut door = PoboxDoorController::with_unlock_cache(
        fx.state_dir.clone(),
        true,
        std::sync::Arc::clone(&unlock_cache),
    )
    .with_poll_interval(Duration::from_millis(25));
    let opened = door.open("farm", 3600, 10, false).await.unwrap();
    let carol1 = submit_test_join_knock(
        &fx.registry_url,
        &opened.door_code,
        "carol",
        "carol-old",
        true,
    )
    .await;
    let snap1 = inspect_pen_pending_approvals(&fx.state_dir, true, "farm", false, &unlock_cache)
        .await
        .unwrap();
    let c1_knock_id = snap1.join_drops[0].knock_id.clone();
    let ctx = CommandContext {
        state_dir: fx.state_dir.clone(),
        using_default_state_dir: false,
        allow_insecure_http: true,
        config: crate::config::HogmanConfig::default(),
        owner_unlock_cache: std::sync::Arc::clone(&unlock_cache),
    };
    let _ = execute_commit_join_approval(
        ctx.clone(),
        "farm".to_owned(),
        opened.window_id_hex.clone(),
        c1_knock_id,
        false,
        false,
        None,
    )
    .await;

    let carol_mid = {
        let mut st = crate::state::ClientStore::open(fx.state_dir.clone()).unwrap();
        let kc = crate::state::open_device_keychains(&fx.state_dir).unwrap();
        let gid = st.find_by_slug("farm").unwrap().group_id;
        let mid = st
            .get_pen(&gid)
            .unwrap()
            .directory
            .as_ref()
            .unwrap()
            .members[&carol1.device_pubkey]
            .member_id
            .expect("carol Phase-B member_id");
        kick_devices(&mut st, &kc, "farm", &[carol1.device_pubkey], true)
            .await
            .unwrap();
        fx.mock.lock().unwrap().directory_cbor = None;
        // Authorize 7-day pending restore; `"carol"` MUST remain in `retired_handles`!
        restore_member(&mut st, &kc, "farm", "carol", false, true)
            .await
            .unwrap();
        assert_eq!(
            st.get_pen(&gid)
                .unwrap()
                .directory
                .as_ref()
                .unwrap()
                .retired_handles
                .get("carol"),
            Some(&mid),
            "pending restore must keep carol in dir.retired_handles"
        );
        mid
    };
    let carol_mid_hex = hex::encode(carol_mid);

    // 2. Returning `carol` knocks -> live poller & standalone inspect surface `pending_restore_member_id`!
    let carol2 = submit_test_join_knock(
        &fx.registry_url,
        &opened.door_code,
        "carol",
        "carol-new",
        true,
    )
    .await;

    let snap2 = inspect_pen_pending_approvals(&fx.state_dir, true, "farm", false, &unlock_cache)
        .await
        .unwrap();
    let inspected_carol = snap2
        .join_drops
        .iter()
        .find(|d| d.drop.knock.pk_device == carol2.device_pubkey)
        .expect("carol2 knock inspected");
    assert_eq!(
        inspected_carol.pending_restore_member_id.as_deref(),
        Some(carol_mid_hex.as_str())
    );

    let mut live_knock = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Some(DoorEvent::Updated(view)) = door.poll_event()
            && let Some(k) = view
                .pending_knocks
                .into_iter()
                .find(|k| k.handle == "carol" && k.device_name == "carol-new")
        {
            live_knock = Some(k);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let live_k = live_knock.expect("live poller must surface carol2 restore knock");
    assert_eq!(
        live_k.pending_restore_member_id.as_deref(),
        Some(carol_mid_hex.as_str())
    );

    // 3. Open `ApproveKnock` modal -> renders prominent restore warning, `y` + Enter MUST open
    //    Step 2 `ApproveEscalation` (impossible to silently click past!), Step 2 rejects `y`/wrong
    //    handle, and exact `"carol"` + Enter emits `confirm_restore_handle: Some("carol")`
    //    while preserving `Tab`-toggled `client_only`!
    let t0 = Instant::now();
    let t1 = t0 + CONFIRM_ENTER_DEBOUNCE;
    let t2 = t1 + CONFIRM_ENTER_DEBOUNCE;
    let mut state = TuiState::new(
        Some("farm".to_owned()),
        load_tui_snapshot(
            &fx.state_dir,
            false,
            &crate::config::HogmanConfig::default(),
        )
        .await,
    );
    state.open_modal_at(
        ModalState::ApproveKnock {
            pen_slug: "farm".to_owned(),
            door_id_hex: opened.window_id_hex.clone(),
            knock_id: live_k.knock_id.clone(),
            door_kind: DoorKind::JoinPen,
            handle: "carol".to_owned(),
            device_name: "carol-new".to_owned(),
            fingerprint: live_k.fingerprint.clone(),
            wants_host: true,
            client_only: false,
            sas_code: live_k.sas_code.clone(),
            is_owner_handle_collision: false,
            pending_restore_member_id: Some(carol_mid_hex.clone()),
            from_live_door: true,
            input: ModalInput::new("y"),
            error: None,
        },
        t0,
    );
    let (step1_term, _) = render_with_output_to_terminal_at(120, 36, &state, &theme, t1);
    let step1_text = buffer_text(&step1_term);
    assert!(
        step1_text.contains("RESTORES @carol's original identity")
            && step1_text.contains(&carol_mid_hex)
            && step1_text.contains("inherit all app accounts")
            && step1_text.contains("keyed to @carol"),
        "Step 1 ApproveKnock modal must show prominent restore warning:\n{step1_text}"
    );
    // Toggle `--client-only` via Tab, then confirm Step 1 (`y` + Enter) -> opens Step 2 escalation!
    assert_eq!(press(&mut state, KeyCode::Tab, t1), KeyAction::None);
    assert_eq!(press(&mut state, KeyCode::Enter, t1), KeyAction::None);
    assert!(matches!(
        state.modal,
        Some(ModalState::ApproveEscalation {
            ref required_token,
            ref restore_member_id,
            client_only: true,
            ..
        }) if required_token == "carol" && restore_member_id.as_deref() == Some(carol_mid_hex.as_str())
    ));

    let (step2_term, _) = render_with_output_to_terminal_at(120, 36, &state, &theme, t2);
    let step2_text = buffer_text(&step2_term);
    assert!(
        step2_text.contains("RESTORES @carol's original identity")
            && step2_text.contains(&carol_mid_hex)
            && step2_text.contains("inherit all app accounts")
            && step2_text.contains("keyed to @carol")
            && step2_text.contains("Type exact carol + Enter:"),
        "Step 2 ApproveEscalation modal must show prominent restore warning and handle prompt:\n{step2_text}"
    );

    // Step 2 rejects bare `y`, `yes`, and wrong handle fail-closed!
    for wrong in ["", "y", "yes", "CAROL", "bob"] {
        assert!(
            matches!(
                evaluate_modal_confirmation(state.modal.as_ref().unwrap(), wrong),
                ModalConfirmDecision::Invalid(_)
            ),
            "Step 2 restore escalation must reject {wrong:?}"
        );
    }
    // Typing exact `"carol"` + Enter emits `ResolveLiveKnock(Approve { confirm_restore_handle: Some("carol"), client_only: true })`!
    for ch in "carol".chars() {
        press(&mut state, KeyCode::Char(ch), t2);
    }
    let action = press(&mut state, KeyCode::Enter, t2);
    assert_eq!(
        action,
        KeyAction::ResolveLiveKnock {
            pen_slug: "farm".to_owned(),
            door_id_hex: opened.window_id_hex.clone(),
            decision: DoorKnockDecision::Approve {
                door_id_hex: opened.window_id_hex.clone(),
                knock_id: live_k.knock_id.clone(),
                client_only: true,
                confirm_owner_handle: false,
                confirm_restore_handle: Some("carol".to_owned()),
            },
        }
    );

    // Direct `resolve_knock` without `confirm_restore_handle` fails closed!
    let unconfirmed_err = door
        .resolve_knock(DoorKnockDecision::Approve {
            door_id_hex: opened.window_id_hex.clone(),
            knock_id: live_k.knock_id.clone(),
            client_only: true,
            confirm_owner_handle: false,
            confirm_restore_handle: None,
        })
        .await
        .expect_err("resolve_knock without confirm_restore_handle must fail closed");
    assert!(
        unconfirmed_err
            .to_string()
            .contains("explicit handle confirmation"),
        "unexpected error: {unconfirmed_err}"
    );

    // With confirmed handle -> atomically removes `"carol"` from `retired_handles`, binds `carol_mid`,
    // and deletes the pending entry!
    let resolved = door
        .resolve_knock(DoorKnockDecision::Approve {
            door_id_hex: opened.window_id_hex.clone(),
            knock_id: live_k.knock_id.clone(),
            client_only: true,
            confirm_owner_handle: false,
            confirm_restore_handle: Some("carol".to_owned()),
        })
        .await
        .expect("confirmed restore must succeed");
    assert!(matches!(
        resolved,
        DoorKnockResolution::ApprovedJoin {
            ref handle,
            is_host: false,
            ..
        } if handle == "carol"
    ));
    {
        let st = crate::state::ClientStore::open(fx.state_dir.clone()).unwrap();
        let rec = st.find_by_slug("farm").unwrap();
        let dir = rec.directory.as_ref().unwrap();
        assert_eq!(dir.members[&carol2.device_pubkey].member_id, Some(carol_mid));
        assert!(!dir.retired_handles.contains_key("carol"));
        assert!(!rec.pending_restored_member_ids.contains_key("carol"));
    }

    // 4. `ApproveBackfill` with `pending_restore_member_id` also rejects `y` and requires exact handle!
    let bf_restore = ModalState::ApproveBackfill {
        pen_slug: "farm".to_owned(),
        door_id_hex: opened.window_id_hex.clone(),
        knock_id: "bf-1".to_owned(),
        handle: "carol".to_owned(),
        device_name: "carol-new".to_owned(),
        fingerprint: "1122-3344-5566-7788".to_owned(),
        is_owner_handle_collision: false,
        pending_restore_member_id: Some(carol_mid_hex.clone()),
        input: ModalInput::default(),
        error: None,
    };
    assert!(matches!(
        evaluate_modal_confirmation(&bf_restore, "y"),
        ModalConfirmDecision::Invalid(_)
    ));
    assert_eq!(
        evaluate_modal_confirmation(&bf_restore, "carol"),
        ModalConfirmDecision::Confirmed
    );

    // 5. Kick `carol` again -> authorize restore -> `--cancel` -> subsequent knock refused as retired!
    {
        let mut st = crate::state::ClientStore::open(fx.state_dir.clone()).unwrap();
        let kc = crate::state::open_device_keychains(&fx.state_dir).unwrap();
        kick_devices(&mut st, &kc, "farm", &[carol2.device_pubkey], true)
            .await
            .unwrap();
        fx.mock.lock().unwrap().directory_cbor = None;
        restore_member(&mut st, &kc, "farm", "carol", false, true)
            .await
            .unwrap();
        let cancelled = cancel_restore_member(&mut st, &kc, "farm", "carol").unwrap();
        assert_eq!(cancelled.original_member_id, carol_mid_hex);
    }
    let carol3 = submit_test_join_knock(
        &fx.registry_url,
        &opened.door_code,
        "carol",
        "carol-after-cancel",
        true,
    )
    .await;
    let snap3 = inspect_pen_pending_approvals(&fx.state_dir, true, "farm", false, &unlock_cache)
        .await
        .unwrap();
    let c3 = snap3
        .join_drops
        .iter()
        .find(|d| d.drop.knock.pk_device == carol3.device_pubkey)
        .unwrap();
    assert_eq!(c3.pending_restore_member_id, None);
    let cancel_rep = execute_commit_join_approval(
        ctx.clone(),
        "farm".to_owned(),
        opened.window_id_hex.clone(),
        c3.knock_id.clone(),
        false,
        false,
        Some("carol".to_owned()),
    )
    .await;
    assert!(
        cancel_rep
            .logs
            .iter()
            .any(|(lvl, msg)| *lvl == LogLevel::Error && msg.contains("previously retired")),
        "cancelled restore must fail closed as retired handle: {:?}",
        cancel_rep.logs
    );

    // 6. Expired pending restore (> 7 days old) -> fails closed as retired handle and gets pruned!
    {
        let mut st = crate::state::ClientStore::open(fx.state_dir.clone()).unwrap();
        let gid = st.find_by_slug("farm").unwrap().group_id;
        let now = crate::ops::unix_now_secs();
        st.mutate_pen_atomic(&gid, |r| {
            r.pending_restored_member_ids.insert(
                "carol".to_owned(),
                PendingMemberRestore {
                    member_id: carol_mid,
                    created_at_unix: now - 8 * 86_400,
                    expires_at_unix: now - 86_400,
                },
            );
            Ok(())
        })
        .unwrap();
    }
    let exp_rep = execute_commit_join_approval(
        ctx,
        "farm".to_owned(),
        opened.window_id_hex.clone(),
        c3.knock_id.clone(),
        false,
        false,
        Some("carol".to_owned()),
    )
    .await;
    assert!(
        exp_rep
            .logs
            .iter()
            .any(|(lvl, msg)| *lvl == LogLevel::Error && msg.contains("expired")),
        "expired restore must fail closed noting expiry: {:?}",
        exp_rep.logs
    );
    let st_after_exp = crate::state::ClientStore::open(fx.state_dir.clone()).unwrap();
    assert!(
        !st_after_exp
            .find_by_slug("farm")
            .unwrap()
            .pending_restored_member_ids
            .contains_key("carol"),
        "expired pending restore must be pruned fail-closed"
    );
}
