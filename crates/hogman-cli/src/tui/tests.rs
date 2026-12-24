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
    DoorController, DoorEvent, DoorFuture, DoorKnockDecision, DoorKnockResolution, KeyAction,
    apply_action_report, check_tui_panicked, drain_door_events_at, handle_key_event_at,
    handle_paste_event, resolve_copy_payload,
};
use super::commands::{
    CommandContext, ModalConfirmDecision, check_pen_mutable, evaluate_modal_confirmation,
    execute_commit_add_own_forward, execute_commit_join_approval, execute_commit_owner_device_add,
    execute_kick_device, execute_refresh_approvals, execute_send_dm, execute_send_shout,
    format_in_flight_interrupt_warning,
};
use super::osc8::{
    Osc8Link, build_validated_share_https_url, emit_osc8_links, validate_osc8_https_url,
};
use super::render::{RenderOutput, render, render_with_output, render_with_output_at};
use super::sanitize::{format_safe_error, sanitize_multiline, sanitize_single_line};
use super::state::{
    ActiveDoorView, CONFIRM_ENTER_DEBOUNCE, ComposeMode, DoorTtlPreset, FocusPanel, LogLevel,
    MAX_INPUT_BYTES, ModalInput, ModalInputInsert, ModalState, NewShareField, PendingDoorKnockView,
    PendingRequestItem, PersistedDoorBanner, RightTab, ServiceHealthSummary, TuiSnapshot, TuiState,
    load_tui_snapshot,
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
            hostd: Some(sample_service(ServiceKind::Hostd, true, Some(1011))),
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
    ) -> DoorFuture<'a, anyhow::Result<ActiveDoorView>> {
        Box::pin(async { anyhow::bail!("unused") })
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

    for (focus, tab) in [
        (FocusPanel::Pens, RightTab::Details),
        (FocusPanel::Devices, RightTab::Details),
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
        if focus == FocusPanel::Devices && tab == RightTab::Details {
            assert!(
                rendered.contains("laptop\\u{200b}"),
                "expected escaped U+200B in device view:\n{rendered}"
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

    // At 80x24: compact brand `[HÖGMAN]`, `D:OK H:OK`, `Doors/Reqs`, and right-priority badges intact!
    let term80 = render_to_terminal(80, 24, &pop, &theme);
    let rows80 = buffer_rows(&term80);
    assert!(
        rows80[0].contains("[HÖGMAN]"),
        "expected compact brand at 80 cols: {:?}",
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

    // At 120x36: full brand `[HÖGMAN VT100]`, `daemon:OK hostd:OK`, `Doors & Requests`.
    let term120 = render_to_terminal(120, 36, &pop, &theme);
    let rows120 = buffer_rows(&term120);
    assert!(rows120[0].contains("[HÖGMAN VT100]"));
    assert!(rows120[0].contains("daemon:OK") && rows120[0].contains("hostd:OK"));
    let text120 = buffer_text(&term120);
    assert!(text120.contains("Doors & Requests"));
    assert!(text120.contains("[1] Pens"));
    assert!(text120.contains("[2] Devices"));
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
            sas_code: "654-321".to_owned(),
            is_owner_handle_collision: false,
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

    // 3. Game share (`mc`) MUST NEVER emit an OSC 8 link or https:// URL; shows `hogman game connect`.
    let _ = press(&mut state, KeyCode::Char('j'), now);
    let (term_game, out_game) = render_with_output_to_terminal(120, 36, &state, &theme);
    assert!(
        out_game.links.is_empty(),
        "HostShareKind::Game must NEVER emit OSC 8 links: {:?}",
        out_game.links
    );
    let game_text = buffer_text(&term_game);
    assert!(game_text.contains("hogman game connect --pen homepen mc"));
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
    assert_eq!(state.focus, FocusPanel::Devices);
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

    // In [2] Devices: `j` moves down, `k` strictly moves UP and NEVER opens KickDevice!
    let _ = press(&mut state, KeyCode::Char('2'), now);
    let _ = press(&mut state, KeyCode::Char('j'), now);
    assert_eq!(state.panel_state(FocusPanel::Devices).selected_index, 1);
    let _ = press(&mut state, KeyCode::Char('k'), now);
    assert_eq!(state.panel_state(FocusPanel::Devices).selected_index, 0);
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

    // [2] Devices -> Key ID fingerprint
    state.focus = FocusPanel::Devices;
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
    let _ = press(&mut state, KeyCode::Char('G'), now); // Jump to `mc` (Game)
    assert_eq!(
        resolve_copy_payload(&state).unwrap().0,
        "hogman game connect --pen homepen mc"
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
    state.focus = FocusPanel::Devices;

    // 1. Self-kick of active owner device is strictly blocked!
    let _ = press(&mut state, KeyCode::Char('x'), t0);
    assert!(state.modal.is_none());
    assert!(state.log_lines.iter().any(|l| {
        l.text
            .contains("Cannot kick this active owner device — use hogman recover")
    }));

    // 2. Secondary owner-handle device (`owner-ipad`, index 1) requires exact case-sensitive `KICK`!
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

    // 3. Server `[SRV]` (`bob / nas-box`, index 2) ALSO requires exact `KICK`!
    let _ = press(&mut state, KeyCode::Char('j'), t0);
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

    // 4. Personal non-owner device (`carol / carol-phone`, index 3) accepts `y`, `yes`, or `KICK`!
    let _ = press(&mut state, KeyCode::Char('j'), t0);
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

    // 5. ApproveKnock (`wants_host=true`) -> `y` + Enter escalates to exact `SERVER` with fresh debounce!
    let srv_knock = ModalState::ApproveKnock {
        pen_slug: "homepen".to_owned(),
        door_id_hex: "01".repeat(16),
        knock_id: "02".repeat(16),
        door_kind: DoorKind::JoinPen,
        handle: "dave".to_owned(),
        device_name: "srv-box".to_owned(),
        fingerprint: "1122-3344-5566-7788".to_owned(),
        wants_host: true,
        sas_code: "957-115".to_owned(),
        is_owner_handle_collision: false,
        from_live_door: true,
        input: ModalInput::new("y"),
        error: None,
    };
    state.open_modal_at(srv_knock, t0);
    let t1 = t0 + CONFIRM_ENTER_DEBOUNCE;
    assert_eq!(press(&mut state, KeyCode::Enter, t1), KeyAction::None);
    assert!(matches!(
        state.modal,
        Some(ModalState::ApproveEscalation {
            required_token: "SERVER",
            ..
        })
    ));
    assert_eq!(state.confirm_installed_at, Some(t1));

    // Lowercase "server" fails; exact "SERVER" after debounce succeeds!
    type_str(&mut state, "server", t1 + CONFIRM_ENTER_DEBOUNCE);
    assert_eq!(
        press(&mut state, KeyCode::Enter, t1 + CONFIRM_ENTER_DEBOUNCE),
        KeyAction::None
    );
    assert!(state.modal.is_some());
    if let Some(ref mut m) = state.modal {
        m.active_input_mut().unwrap().clear();
    }
    type_str(&mut state, "SERVER", t1 + CONFIRM_ENTER_DEBOUNCE);
    assert_eq!(
        press(&mut state, KeyCode::Enter, t1 + CONFIRM_ENTER_DEBOUNCE),
        KeyAction::ResolveLiveKnock {
            pen_slug: "homepen".to_owned(),
            door_id_hex: "01".repeat(16),
            decision: DoorKnockDecision::Approve {
                knock_id: "02".repeat(16),
                confirm_server: Some("SERVER".to_owned()),
                confirm_owner_handle: false,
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
            (FocusPanel::Devices, KeyCode::Char('x')),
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
fn open_door_config_enforces_owner_1_to_10_and_non_owner_locked_1() {
    let now = Instant::now();

    // 1. Owner opens JoinPen config (default 1h, max_drops 10, adjustable 1..=10).
    let mut owner_state = sample_multi_pen_state();
    let _ = press(&mut owner_state, KeyCode::Char('o'), now);
    assert!(matches!(
        owner_state.modal,
        Some(ModalState::OpenDoorConfig {
            door_kind: DoorKind::JoinPen,
            ttl_preset: DoorTtlPreset::OneHour,
            max_drops: 10,
            ..
        })
    ));
    let _ = press(&mut owner_state, KeyCode::Right, now);
    let _ = press(&mut owner_state, KeyCode::Char('-'), now);
    let _ = press(&mut owner_state, KeyCode::Char('-'), now);
    assert_eq!(
        press(&mut owner_state, KeyCode::Enter, now),
        KeyAction::OpenDoor {
            pen_slug: "pen-a".to_owned(),
            ttl_secs: 86_400,
            max_drops: 8,
        }
    );

    // 2. Non-owner opens AddOwnDevice config locked to max_drops = 1!
    let mut mem_state = sample_multi_pen_state();
    mem_state.select_pen("pen-b");
    let _ = press(&mut mem_state, KeyCode::Char('o'), now);
    assert!(matches!(
        mem_state.modal,
        Some(ModalState::OpenDoorConfig {
            door_kind: DoorKind::AddOwnDevice,
            max_drops: 1,
            ..
        })
    ));
    let _ = press(&mut mem_state, KeyCode::Char('+'), now);
    assert_eq!(
        press(&mut mem_state, KeyCode::Enter, now),
        KeyAction::OpenDoor {
            pen_slug: "pen-b".to_owned(),
            ttl_secs: 3_600,
            max_drops: 1,
        }
    );

    // 3. Existing shell-opened door opens OpenDoorAlreadyExists; `c` triggers CloseDoor(reopen_after: true).
    let mut existing = sample_multi_pen_state();
    existing.snapshot.open_doors_by_pen.insert(
        "pen-a".to_owned(),
        PersistedDoorBanner {
            door_id_hex: "ab".repeat(16),
            expires_at_unix: crate::ops::unix_now_secs() + 1800,
        },
    );
    let _ = press(&mut existing, KeyCode::Char('o'), now);
    assert!(matches!(
        existing.modal,
        Some(ModalState::OpenDoorAlreadyExists { .. })
    ));
    assert_eq!(
        press(&mut existing, KeyCode::Char('c'), now),
        KeyAction::CloseDoor {
            pen_slug: Some("pen-a".to_owned()),
            door_id: Some("ab".repeat(16)),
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
            sas_code: "957-115".to_owned(),
            is_owner_handle_collision: false,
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

    let rendered = buffer_text(&render_to_terminal(120, 36, &state, &theme));
    assert!(rendered.contains("[PIN #4] @alice: Maintenance window at 22:00 UTC"));
    assert!(rendered.contains("[DM] @bob: NAS backup finished"));
    assert!(rendered.contains("[SECRET deadbeef]"));
    assert!(rendered.contains("hogman inbox read-secret"));
    assert!(rendered.contains("[AGENT cafebabe]"));
    assert!(rendered.contains("never rendered raw"));

    // Compose modal: `m` from [2] Devices pre-fills selected `@handle`; Ctrl-T toggles DM/Shout;
    // Ctrl-P toggles `--pin` ONLY for owners!
    state.focus = FocusPanel::Devices;
    let _ = press(&mut state, KeyCode::Char('j'), now); // owner-ipad
    let _ = press(&mut state, KeyCode::Char('j'), now); // bob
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
        TuiAwareMakeWriter, activate_tui_tracing_sink, deactivate_tui_tracing_sink, is_tui_active,
    };

    let (tx, mut rx) = mpsc::unbounded_channel();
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
    group_id: hogman_dag::GroupId,
    registry_url: url::Url,
    mock: std::sync::Arc<std::sync::Mutex<crate::ops::pobox_door::tests::MockState>>,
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

    use crate::ops::pobox_door::tests::{MockState, spawn_mock_registry};
    use crate::ops::{
        load_or_init_master_seed, store_device_hybrid_kem, store_owner_kem_keypair,
        store_owner_secret_key, store_pen_gmk, unix_now_secs,
    };
    use crate::state::{ClientStore, LocalFileKeychain, PenClientRecord};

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
    let owner_kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
    let mut member_store = ClientStore::open(member_dir.clone()).unwrap();
    let member_kc = LocalFileKeychain::open(member_dir.join("keys")).unwrap();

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
            ek_recovery: rec_bundle.ek_recovery,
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
    };
    let snap = load_tui_snapshot(&fx.state_dir, false, &ctx.config).await;
    let mut state = TuiState::new(Some("farm".to_owned()), snap);
    let mut door = PoboxDoorController::new(fx.state_dir.clone(), true)
        .with_poll_interval(Duration::from_millis(25));

    // 1. Open a multi-drop JoinPen door (max 10).
    let active_door = door.open("farm", 600, 10).await.unwrap();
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

    // 4. Approve personal (`dave`) via typed executor.
    let dave_rep = execute_commit_join_approval(
        ctx.clone(),
        "farm".to_owned(),
        active_door.window_id_hex.clone(),
        dave.device_pubkey.to_hex(),
        None,
        false,
    )
    .await;
    apply_action_report(&mut state, dave_rep, Instant::now());
    assert_eq!(fx.mock.lock().unwrap().entries.len(), 3);

    // 5. Approve server (`bob`) with exact `SERVER` -> AddDevice(is_host=true) + IssueCertGrant.
    let bob_rep = execute_commit_join_approval(
        ctx.clone(),
        "farm".to_owned(),
        active_door.window_id_hex.clone(),
        bob.device_pubkey.to_hex(),
        Some("SERVER".to_owned()),
        false,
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
        owner_col.device_pubkey.to_hex(),
        None,
        true,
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
    let kc = crate::state::LocalFileKeychain::open(fx.state_dir.join("keys")).unwrap();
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
    };
    let owner_ctx = CommandContext {
        state_dir: fx.state_dir.clone(),
        using_default_state_dir: false,
        allow_insecure_http: true,
        config: crate::config::HogmanConfig::default(),
    };

    // 1. Non-owner (`alice`) opens an `AddOwnDevice` door (max_drops forced to 1 even if 10 passed!).
    let mut mem_door = PoboxDoorController::new(fx.member_state_dir.clone(), true)
        .with_poll_interval(Duration::from_millis(25));
    let opened = mem_door.open("farm", 3600, 10).await.unwrap();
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
    assert!(matches!(
        mem_approvals.items.as_slice(),
        [PendingRequestItem::AddOwnDrop { device_name, .. }] if device_name == "alice-phone"
    ));

    // 4. Alice forwards SAS-verified AddOwnDevice to pen owner -> closes door & sends owner envelope!
    let fwd_rep = execute_commit_add_own_forward(
        member_ctx,
        "farm".to_owned(),
        opened.window_id_hex.clone(),
        phone.device_pubkey.to_hex(),
    )
    .await;
    assert!(fwd_rep.close_live_door_id.is_some());
    let mem_kc = crate::state::LocalFileKeychain::open(fx.member_state_dir.join("keys")).unwrap();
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

    // 6. Owner approves `OwnerDeviceAdd` -> commits Layer-0 AddDevice & acks owner envelope!
    let appr_rep = execute_commit_owner_device_add(owner_ctx, "farm".to_owned(), msg_id_hex).await;
    assert!(
        appr_rep
            .logs
            .iter()
            .any(|(lvl, m)| *lvl == LogLevel::Ok && m.contains("alice-phone"))
    );
    assert_eq!(fx.mock.lock().unwrap().entries.len(), 3);
    assert_eq!(fx.mock.lock().unwrap().acked_owner_ids.len(), 1);
}

#[tokio::test]
async fn vt100_pobox_live_controller_resolve_knock_auto_closes_single_drop_door() {
    use super::pobox_door::{PoboxDoorController, parse_door_id_hex};

    let fx = setup_pobox_tui_fixture("live-single").await;
    let mut door = PoboxDoorController::new(fx.state_dir.clone(), true)
        .with_poll_interval(Duration::from_millis(25));
    let active = door.open("farm", 3600, 1).await.unwrap();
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

    let res = door
        .resolve_knock(DoorKnockDecision::Approve {
            knock_id: erin.device_pubkey.to_hex(),
            confirm_server: None,
            confirm_owner_handle: false,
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
    assert_eq!(fx.mock.lock().unwrap().entries.len(), 3);
    let kc = crate::state::LocalFileKeychain::open(fx.state_dir.join("keys")).unwrap();
    assert!(
        crate::state::load_door_secret(&kc, &door_id)
            .unwrap()
            .is_none()
    );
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
    };
    let member_ctx = CommandContext {
        state_dir: fx.member_state_dir.clone(),
        using_default_state_dir: false,
        allow_insecure_http: true,
        config: crate::config::HogmanConfig::default(),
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
