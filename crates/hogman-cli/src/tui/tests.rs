//! Unit and `TestBackend` rendering tests for `hogman vt100`.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::style::Color;

use hogman_dag::Ed25519PublicKey;
use hogman_dag::pobox::DoorKind;

use crate::cli::{PenStatusView, StatusReport};
use crate::daemon::{AdminDashboardSnapshot, AdminMemberView, AdminPenView, AdminShareView};

use super::app::{
    DoorController, DoorEvent, DoorFuture, DoorKnockDecision, DoorKnockResolution, apply_outcome,
    check_tui_panicked, drain_door_events_at, handle_key_event_at, handle_mouse_event,
    handle_mouse_event_at, handle_paste_event,
};
use super::commands::{
    CommandContext, CommandOutcome, ConfirmAction, SlashCommand, evaluate_confirmation,
    format_in_flight_interrupt_warning, parse_slash_command, tokenize_args,
};
use super::osc8::{
    Osc8Link, build_validated_share_https_url, emit_osc8_links, validate_osc8_https_url,
};
use super::render::{HitTarget, RenderOutput, render, render_with_output};
use super::sanitize::{format_safe_error, sanitize_multiline, sanitize_single_line};
use super::state::{
    ActiveDoorView, CONFIRM_ENTER_DEBOUNCE, LogLevel, MAX_INPUT_BYTES, PendingConfirmation,
    PendingDoorKnockView, TuiSnapshot, TuiState,
};
use super::theme::Theme;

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

fn sample_status_report(pens: &[(&str, bool)]) -> StatusReport {
    StatusReport {
        default_pen: pens.first().map(|(s, _)| (*s).to_owned()),
        state_dir: "/tmp/hogman-test".to_owned(),
        daemon_socket_ready: true,
        daemon_socket_error: None,
        pens: pens
            .iter()
            .map(|(slug, is_owner)| PenStatusView {
                pen_slug: (*slug).to_owned(),
                pen_apex: "p.example.net".to_owned(),
                status: "active".to_owned(),
                delete_seq: None,
                delete_at_unix: None,
                is_owner: *is_owner,
                head_seq: 12,
                owner_epoch: 1,
                gmk_epoch: 2,
                members: Vec::new(),
                pending_notices: Vec::new(),
                self_revokes_since_gmk_rotation: 0,
                staged_recovery_keys: Vec::new(),
                warnings: Vec::new(),
            })
            .collect(),
    }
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

fn sample_populated_state() -> TuiState {
    let snapshot = TuiSnapshot {
        dashboard: AdminDashboardSnapshot {
            pens: vec![AdminPenView {
                pen_slug: "homepen".to_owned(),
                pen_apex: "p.example.net".to_owned(),
                pen_name: "Home Pen".to_owned(),
                status: "active".to_owned(),
                owner_epoch: 1,
                gmk_epoch: 2,
                head_seq: 12,
                proxy_port: Some(43210),
                members: vec![
                    AdminMemberView {
                        handle: "alice".to_owned(),
                        device_name: "laptop".to_owned(),
                        device_pubkey_hex: "aa".repeat(32),
                        is_host: false,
                    },
                    AdminMemberView {
                        handle: "bob".to_owned(),
                        device_name: "nas-box".to_owned(),
                        device_pubkey_hex: "bb".repeat(32),
                        is_host: true,
                    },
                ],
                shares: vec![
                    AdminShareView {
                        share_slug: "photos".to_owned(),
                        fqdn: "photos--homepen.p.example.net".to_owned(),
                        display_name: "Family Photos".to_owned(),
                        cert_status: Some("ready".to_owned()),
                    },
                    AdminShareView {
                        share_slug: "wiki".to_owned(),
                        fqdn: "wiki--homepen.p.example.net".to_owned(),
                        display_name: "Wiki".to_owned(),
                        cert_status: Some("minting".to_owned()),
                    },
                    AdminShareView {
                        share_slug: "mc".to_owned(),
                        fqdn: "mc--homepen.p.example.net".to_owned(),
                        display_name: "Minecraft".to_owned(),
                        cert_status: None,
                    },
                ],
                expiring_cert_grants: Vec::new(),
                auto_renew_audit: Vec::new(),
            }],
            applied_mutations: Vec::new(),
            warnings: Vec::new(),
        },
        daemon_running: true,
        status: Some(sample_status_report(&[("homepen", true)])),
        ..TuiSnapshot::default()
    };
    let mut state = TuiState::new(Some("homepen".to_owned()), snapshot);
    state.push_log(LogLevel::Ok, "Synced 'homepen': seq=12.");
    state
}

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
fn parse_slash_commands_and_quotes() {
    assert_eq!(parse_slash_command("/help"), Ok(SlashCommand::Help));
    assert_eq!(parse_slash_command("/status"), Ok(SlashCommand::Status));
    assert_eq!(parse_slash_command("/admin"), Ok(SlashCommand::Admin));
    assert_eq!(parse_slash_command("/sync"), Ok(SlashCommand::Sync));
    assert_eq!(parse_slash_command("/doctor"), Ok(SlashCommand::Doctor));
    assert_eq!(
        parse_slash_command("/pen homepen"),
        Ok(SlashCommand::Pen {
            slug: Some("homepen".to_owned())
        })
    );
    assert_eq!(
        parse_slash_command("/approve"),
        Ok(SlashCommand::ApproveInteractive)
    );
    assert_eq!(
        parse_slash_command("/approve list"),
        Ok(SlashCommand::ApproveList)
    );
    assert_eq!(
        parse_slash_command("/approve 123-456"),
        Ok(SlashCommand::ApproveCode {
            verify_code: "123456".to_owned(),
        })
    );
    assert!(parse_slash_command("/approve 123-456 --server").is_err());
    assert_eq!(
        parse_slash_command(
            "/share app 127.0.0.1:8080 --display-name \"My App\" --allow-dir-listing"
        ),
        Ok(SlashCommand::SharePublish {
            slug: "app".to_owned(),
            target: "127.0.0.1:8080".to_owned(),
            display_name: Some("My App".to_owned()),
            allow_dir_listing: true,
        })
    );
    assert_eq!(
        parse_slash_command("/unshare app"),
        Ok(SlashCommand::Unshare {
            slug: "app".to_owned(),
        })
    );
    assert_eq!(
        parse_slash_command("/kick alice --device laptop"),
        Ok(SlashCommand::Kick {
            target: "alice".to_owned(),
            device: Some("laptop".to_owned()),
        })
    );
    assert_eq!(
        parse_slash_command("/open"),
        Ok(SlashCommand::Open {
            ttl_secs: 3_600,
            max_drops: 10,
        })
    );
    assert_eq!(
        parse_slash_command("/open --ttl 2h"),
        Ok(SlashCommand::Open {
            ttl_secs: 7_200,
            max_drops: 10,
        })
    );
    assert_eq!(
        parse_slash_command("/open --for 10m --max-drops 10"),
        Ok(SlashCommand::Open {
            ttl_secs: 600,
            max_drops: 10,
        })
    );
    assert!(parse_slash_command("/open --no-timeout").is_err());
    assert!(parse_slash_command("/open --max-drops 0").is_err());
    assert!(parse_slash_command("/open --max-drops 101").is_err());
    assert!(parse_slash_command("/open --for 8d").is_err());
    assert_eq!(
        parse_slash_command("/close"),
        Ok(SlashCommand::Close { door_id: None })
    );
    assert_eq!(
        parse_slash_command(&format!("/close {}", "ab".repeat(16))),
        Ok(SlashCommand::Close {
            door_id: Some("ab".repeat(16)),
        })
    );
    assert!(parse_slash_command("/close not-a-hex-id").is_err());
    assert_eq!(parse_slash_command("/quit"), Ok(SlashCommand::Quit));
    assert_eq!(parse_slash_command("/exit"), Ok(SlashCommand::Quit));

    assert!(parse_slash_command("/open --for 5m --no-timeout").is_err());
    assert!(parse_slash_command("/approve 12ab").is_err());
    assert!(parse_slash_command("help").is_err());
    assert!(tokenize_args("/share a \"unterminated").is_err());
}

#[test]
fn confirmation_gate_checks_kick_confirmation() {
    let kick_pending = PendingConfirmation::Kick {
        pen_slug: "homepen".to_owned(),
        target_summary: "alice / phone".to_owned(),
        device_pubkeys: vec![Ed25519PublicKey([0x44; 32])],
    };
    assert_eq!(
        evaluate_confirmation(&kick_pending, "KICK"),
        ConfirmAction::Kick { confirmed: true }
    );
    assert_eq!(
        evaluate_confirmation(&kick_pending, "yes"),
        ConfirmAction::Kick { confirmed: true }
    );
    assert_eq!(
        evaluate_confirmation(&kick_pending, "no"),
        ConfirmAction::Kick { confirmed: false }
    );
}

#[test]
fn render_empty_populated_door_and_tiny_sizes_without_panic() {
    let theme = Theme::amber();

    // Empty pen 80x24
    let empty = TuiState::new(None, TuiSnapshot::default());
    let term_empty = render_to_terminal(80, 24, &empty, &theme);
    assert!(buffer_text(&term_empty).contains("HÖGMAN VT100"));

    // Populated pen 100x30 (terminal-first #4906 layout)
    let mut populated = sample_populated_state();
    let term_pop = render_to_terminal(100, 30, &populated, &theme);
    let pop_text = buffer_text(&term_pop);
    assert!(pop_text.contains("Home Pen"));
    assert!(pop_text.contains("1 server · 3 shares"));
    assert!(pop_text.contains("Messages"));
    assert!(pop_text.contains("Use hogman msg / shout"));
    assert!(pop_text.contains("Running"));
    assert!(pop_text.contains("Terminal"));
    assert!(pop_text.contains("[TLS]"));
    assert!(pop_text.contains("[MNT]"));
    assert!(!pop_text.contains("owner_epoch"));
    assert!(!pop_text.contains("gmk_epoch"));
    assert!(!pop_text.contains("Msgs: —"));
    assert!(pop_text.contains("Ctrl-A: admin"));

    // Active PO Box door banner with full 6-digit SAS prompt (expected SAS MUST NEVER render).
    populated.active_door = Some(ActiveDoorView {
        window_id_hex: "01".repeat(16),
        pen_slug: "homepen".to_owned(),
        door_code: "hgd1.TESTDOORKEY".to_owned(),
        role_label: "JoinPen".to_owned(),
        expires_label: "5m left".to_owned(),
        knocks_count: 1,
        max_knocks: 10,
        pending_sas: Some(PendingDoorKnockView {
            knock_id: "02".repeat(16),
            door_id_hex: "01".repeat(16),
            door_kind: DoorKind::JoinPen,
            handle: "dave".to_owned(),
            device_name: "tablet".to_owned(),
            fingerprint: "aa11:bb22:cc33:dd44".to_owned(),
            wants_host: false,
            sas_code: "654-321".to_owned(),
            warning: Some("Confirm directly with dave.".to_owned()),
            is_owner_own_device: false,
        }),
    });
    populated.install_confirmation_at(
        PendingConfirmation::DoorKnock {
            knock_id: "02".repeat(16),
            door_id_hex: "01".repeat(16),
            door_kind: DoorKind::JoinPen,
            pen_slug: "homepen".to_owned(),
            handle: "dave".to_owned(),
            device_name: "tablet".to_owned(),
            fingerprint: "aa11:bb22:cc33:dd44".to_owned(),
            wants_host: false,
            sas_code: "654-321".to_owned(),
            is_owner_own_device: false,
            from_live_door: true,
        },
        Instant::now(),
    );
    let term_door = render_to_terminal(100, 30, &populated, &theme);
    let door_text = buffer_text(&term_door);
    assert!(door_text.contains("[DOOR OPEN"));
    assert!(door_text.contains("/close to stop"));
    assert!(
        !door_text.contains("654-321") && !door_text.contains("654321"),
        "expected 6-digit SAS MUST NEVER be rendered before operator types it:\n{door_text}"
    );
    assert!(
        door_text.contains("approve [6-digit SAS / n=skip]>"),
        "missing full 6-digit SAS prompt label:\n{door_text}"
    );

    // Narrow and tiny terminals
    let _ = render_to_terminal(50, 16, &populated, &theme);
    let _ = render_to_terminal(30, 10, &populated, &theme);
}

#[test]
fn render_monochrome_emits_no_rgb_colors() {
    let state = sample_populated_state();
    let term = render_to_terminal(100, 30, &state, &Theme::monochrome());
    for cell in term.backend().buffer().content() {
        assert!(
            !matches!(cell.fg, Color::Rgb(..)),
            "unexpected fg={:?}",
            cell.fg
        );
        assert!(
            !matches!(cell.bg, Color::Rgb(..)),
            "unexpected bg={:?}",
            cell.bg
        );
    }
}

#[test]
fn render_strips_ansi_bombs_from_all_untrusted_fields() {
    let bomb = "\x1b[31m\x1b]52;c;ZXZpbA==\x07\u{009B}2J\u{009D}0;t\u{009C}\u{202E}\u{200B}SAFE";
    let snapshot = TuiSnapshot {
        dashboard: AdminDashboardSnapshot {
            pens: vec![AdminPenView {
                pen_slug: "homepen".to_owned(),
                pen_apex: "p.example.net".to_owned(),
                pen_name: bomb.to_owned(),
                status: "active".to_owned(),
                owner_epoch: 1,
                gmk_epoch: 1,
                head_seq: 1,
                proxy_port: None,
                members: vec![AdminMemberView {
                    handle: bomb.to_owned(),
                    device_name: bomb.to_owned(),
                    device_pubkey_hex: "aa".repeat(32),
                    is_host: true,
                }],
                shares: vec![AdminShareView {
                    share_slug: "app".to_owned(),
                    fqdn: "app--homepen.p.example.net".to_owned(),
                    display_name: bomb.to_owned(),
                    cert_status: Some("ready".to_owned()),
                }],
                expiring_cert_grants: Vec::new(),
                auto_renew_audit: Vec::new(),
            }],
            applied_mutations: Vec::new(),
            warnings: Vec::new(),
        },
        ..TuiSnapshot::default()
    };
    let mut state = TuiState::new(Some("homepen".to_owned()), snapshot);
    state.log_lines.push(super::state::LogLine {
        level: LogLevel::Info,
        text: bomb.to_owned(),
    });

    let term = render_to_terminal(100, 30, &state, &Theme::amber());
    let rendered = buffer_text(&term);
    for forbidden in [
        '\x1b', '\x07', '\u{009B}', '\u{009D}', '\u{202E}', '\u{200B}',
    ] {
        assert!(
            !rendered.contains(forbidden),
            "forbidden char {forbidden:?} leaked into rendered buffer"
        );
    }
    assert!(rendered.contains("SAFE"));
}

fn sample_multi_pen_state() -> TuiState {
    let make_pen = |slug: &str, name: &str| AdminPenView {
        pen_slug: slug.to_owned(),
        pen_apex: "p.example.net".to_owned(),
        pen_name: name.to_owned(),
        status: "active".to_owned(),
        owner_epoch: 1,
        gmk_epoch: 1,
        head_seq: 1,
        proxy_port: None,
        members: Vec::new(),
        shares: Vec::new(),
        expiring_cert_grants: Vec::new(),
        auto_renew_audit: Vec::new(),
    };
    let mut pending_by_pen = std::collections::BTreeMap::new();
    pending_by_pen.insert("pen-a".to_owned(), 0);
    pending_by_pen.insert("pen-b".to_owned(), 2);
    let snapshot = TuiSnapshot {
        dashboard: AdminDashboardSnapshot {
            pens: vec![make_pen("pen-a", "Pen A"), make_pen("pen-b", "Pen B")],
            applied_mutations: Vec::new(),
            warnings: Vec::new(),
        },
        pending_approvals_by_pen: pending_by_pen,
        status: Some(sample_status_report(&[("pen-a", true), ("pen-b", true)])),
        ..TuiSnapshot::default()
    };
    TuiState::new(Some("pen-a".to_owned()), snapshot)
}

#[test]
fn render_pen_switcher_bar_highlights_active_and_badge() {
    let state = sample_multi_pen_state();
    let theme = Theme::amber();
    let term = render_to_terminal(80, 24, &state, &theme);
    let text = buffer_text(&term);
    assert!(text.contains("[1:pen-a]"), "missing [1:pen-a] in {text:?}");
    assert!(
        text.contains("[2:pen-b (2)]"),
        "missing [2:pen-b (2)] in {text:?}"
    );

    // Locate row 1 (top pen switcher bar) and verify active chip and badge have distinct styles.
    let buf = term.backend().buffer();
    let row1_cells: Vec<_> = (0..80).map(|x| buf.cell((x, 1)).expect("cell")).collect();
    let row1_text: String = row1_cells.iter().map(|c| c.symbol()).collect();
    let active_pos = row1_text.find("[1:pen-a]").expect("active chip");
    let badge_pos = row1_text.find("(2)").expect("pending badge");
    let active_cell = row1_cells[active_pos + 1];
    let badge_cell = row1_cells[badge_pos + 1];
    assert_eq!(active_cell.bg, theme.bar().bg.unwrap());
    assert_eq!(badge_cell.fg, theme.warn().fg.unwrap());

    // Footer hint mentions Tab: pen and Ctrl-A: admin.
    assert!(
        text.contains("Tab: pen") && text.contains("Ctrl-A: admin"),
        "missing footer hint in {text:?}"
    );

    // Non-panicking at 50x16 and 30x10.
    let _ = render_to_terminal(50, 16, &state, &theme);
    let _ = render_to_terminal(30, 10, &state, &theme);
}

#[test]
fn render_escapes_zero_width_char_in_device_name() {
    let mut state = sample_populated_state();
    state.snapshot.dashboard.pens[0].members[0].device_name = "laptop\u{200b}".to_owned();
    state.open_admin_overlay();
    let term = render_to_terminal(100, 30, &state, &Theme::amber());
    let rendered = buffer_text(&term);
    assert!(
        rendered.contains("laptop\\u{200b}"),
        "expected escaped U+200B in rendered admin overlay, got: {rendered}"
    );
    assert!(!rendered.contains('\u{200b}'));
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

fn sample_knock(id: &str, sas: &str) -> PendingDoorKnockView {
    PendingDoorKnockView {
        knock_id: id.to_owned(),
        door_id_hex: "01".repeat(16),
        door_kind: DoorKind::JoinPen,
        handle: "dave".to_owned(),
        device_name: "tablet".to_owned(),
        fingerprint: "1122:3344:5566:7788".to_owned(),
        wants_host: false,
        sas_code: sas.to_owned(),
        warning: Some("Verify SAS outside Hogman.".to_owned()),
        is_owner_own_device: false,
    }
}

fn sample_door_view(pending_sas: Option<PendingDoorKnockView>) -> ActiveDoorView {
    ActiveDoorView {
        window_id_hex: "01".repeat(16),
        pen_slug: "homepen".to_owned(),
        door_code: "hgd1.TESTDOORKEY".to_owned(),
        role_label: "JoinPen".to_owned(),
        expires_label: "5m left".to_owned(),
        knocks_count: 1,
        max_knocks: 10,
        pending_sas,
    }
}

#[test]
fn door_knock_queues_behind_kick_and_promotes_on_clear() {
    let t0 = Instant::now();
    let mut state = sample_populated_state();
    state.insert_char('y');
    state.install_confirmation_at(
        PendingConfirmation::Kick {
            pen_slug: "homepen".to_owned(),
            target_summary: "alice / laptop".to_owned(),
            device_pubkeys: vec![Ed25519PublicKey([0x44; 32])],
        },
        t0,
    );
    // Input cleared on install.
    assert!(state.input.is_empty());

    // Incoming knock while Kick is active MUST NOT overwrite Kick.
    state.insert_char('y');
    let mut door = QueueDoorController::default();
    door.events
        .push_back(DoorEvent::Updated(sample_door_view(Some(sample_knock(
            "aa", "957-115",
        )))));
    drain_door_events_at(&mut state, &mut door, t0 + Duration::from_millis(10));

    assert!(matches!(
        state.pending_confirm,
        Some(PendingConfirmation::Kick { .. })
    ));
    assert_eq!(state.queued_door_knocks.len(), 1);
    assert_eq!(state.input, "y");

    // Once Kick clears, queued knock installs automatically and clears input.
    let t1 = t0 + Duration::from_secs(1);
    state.clear_confirmation_at(t1);
    assert!(matches!(
        state.pending_confirm,
        Some(PendingConfirmation::DoorKnock { ref knock_id, .. }) if knock_id == "aa"
    ));
    assert!(state.queued_door_knocks.is_empty());
    assert!(state.input.is_empty());
    assert_eq!(state.confirm_installed_at, Some(t1));
}

#[test]
fn door_updated_none_clears_stale_knock_without_touching_kick() {
    let t0 = Instant::now();

    // 1. Stale live DoorKnock is cleared on Updated(None).
    let mut state = sample_populated_state();
    state.install_confirmation_at(
        PendingConfirmation::DoorKnock {
            knock_id: "aa".to_owned(),
            door_id_hex: "01".repeat(16),
            door_kind: DoorKind::JoinPen,
            pen_slug: "homepen".to_owned(),
            handle: "dave".to_owned(),
            device_name: "tablet".to_owned(),
            fingerprint: "1122:3344:5566:7788".to_owned(),
            wants_host: false,
            sas_code: "957-115".to_owned(),
            is_owner_own_device: false,
            from_live_door: true,
        },
        t0,
    );
    let mut door = QueueDoorController::default();
    door.events
        .push_back(DoorEvent::Updated(sample_door_view(None)));
    drain_door_events_at(&mut state, &mut door, t0 + Duration::from_millis(20));
    assert!(state.pending_confirm.is_none());

    // 2. Active Kick is NOT cleared on Updated(None), and stale queued knock is pruned.
    let mut state = sample_populated_state();
    state.install_confirmation_at(
        PendingConfirmation::Kick {
            pen_slug: "homepen".to_owned(),
            target_summary: "alice / laptop".to_owned(),
            device_pubkeys: vec![Ed25519PublicKey([0x44; 32])],
        },
        t0,
    );
    state
        .queued_door_knocks
        .push_back(sample_knock("aa", "957-115"));
    let mut door = QueueDoorController::default();
    door.events
        .push_back(DoorEvent::Updated(sample_door_view(None)));
    drain_door_events_at(&mut state, &mut door, t0 + Duration::from_millis(20));
    assert!(matches!(
        state.pending_confirm,
        Some(PendingConfirmation::Kick { .. })
    ));
    assert!(state.queued_door_knocks.is_empty());
}

#[tokio::test]
async fn door_knock_enter_debounce_and_full_six_digit_sas_and_escalations() {
    use crossterm::event::{KeyCode, KeyModifiers};

    let cfg = crate::config::HogmanConfig::default();
    let dir = std::path::PathBuf::from("/tmp/hogman-tui-test-nonexistent");
    let ctx = CommandContext {
        state_dir: &dir,
        using_default_state_dir: false,
        allow_insecure_http: false,
        config: &cfg,
    };

    let make_state = |t0: Instant| {
        let mut state = sample_populated_state();
        state.install_confirmation_at(
            PendingConfirmation::DoorKnock {
                knock_id: "bb".to_owned(),
                door_id_hex: "01".repeat(16),
                door_kind: DoorKind::JoinPen,
                pen_slug: "homepen".to_owned(),
                handle: "dave".to_owned(),
                device_name: "tablet".to_owned(),
                fingerprint: "1122:3344:5566:7788".to_owned(),
                wants_host: false,
                sas_code: "957-115".to_owned(),
                is_owner_own_device: false,
                from_live_door: true,
            },
            t0,
        );
        state
    };

    // 1. Enter within < 500ms is ignored and leaves prompt & input intact.
    let t0 = Instant::now();
    let mut state = make_state(t0);
    for ch in "957-115".chars() {
        state.insert_char(ch);
    }
    let outcome = handle_key_event_at(
        &mut state,
        &ctx,
        KeyCode::Enter,
        KeyModifiers::NONE,
        t0 + Duration::from_millis(200),
    )
    .await;
    assert_eq!(outcome, CommandOutcome::None);
    assert!(state.pending_confirm.is_some());
    assert_eq!(state.input, "957-115");

    // 2. After >= 500ms, full 6-digit SAS approves.
    let outcome = handle_key_event_at(
        &mut state,
        &ctx,
        KeyCode::Enter,
        KeyModifiers::NONE,
        t0 + CONFIRM_ENTER_DEBOUNCE,
    )
    .await;
    assert_eq!(
        outcome,
        CommandOutcome::ResolveDoorKnock(DoorKnockDecision::Approve {
            knock_id: "bb".to_owned(),
            typed_sas: "957-115".to_owned(),
            confirm_server: None,
            confirm_owner_handle: false,
        })
    );

    // 3. Plain "y", "yes", last-3-only "115", and wrong digits MUST NOT approve.
    let pending = PendingConfirmation::DoorKnock {
        knock_id: "bb".to_owned(),
        door_id_hex: "01".repeat(16),
        door_kind: DoorKind::JoinPen,
        pen_slug: "homepen".to_owned(),
        handle: "dave".to_owned(),
        device_name: "tablet".to_owned(),
        fingerprint: "1122:3344:5566:7788".to_owned(),
        wants_host: false,
        sas_code: "957-115".to_owned(),
        is_owner_own_device: false,
        from_live_door: true,
    };
    for bad in ["y", "yes", "115", "957", "957-116", "n", "no", ""] {
        assert_eq!(
            evaluate_confirmation(&pending, bad),
            ConfirmAction::DoorKnock {
                knock_id: "bb".to_owned(),
                approved: false,
                typed_sas: bad.trim().to_owned(),
            },
            "expected {bad:?} to NOT approve door knock"
        );
    }
    for good in ["957-115", "957115"] {
        assert_eq!(
            evaluate_confirmation(&pending, good),
            ConfirmAction::DoorKnock {
                knock_id: "bb".to_owned(),
                approved: true,
                typed_sas: good.to_owned(),
            }
        );
    }

    // 4. PoboxEscalation requires exact case-sensitive token ("SERVER" / "OWNER-HANDLE").
    let srv_esc = PendingConfirmation::PoboxEscalation {
        pen_slug: "homepen".to_owned(),
        knock_id: "cc".to_owned(),
        door_id_hex: "01".repeat(16),
        handle: "bob".to_owned(),
        device_name: "srv".to_owned(),
        fingerprint: "aaaa:bbbb:cccc:dddd".to_owned(),
        typed_sas: Some("957-115".to_owned()),
        required_token: "SERVER",
        from_live_door: true,
        backfill_only: false,
    };
    for bad in ["server", "yes", "y", "OWNER-HANDLE", ""] {
        assert_eq!(
            evaluate_confirmation(&srv_esc, bad),
            ConfirmAction::PoboxEscalation { confirmed: false },
            "expected {bad:?} rejected for SERVER escalation"
        );
    }
    assert_eq!(
        evaluate_confirmation(&srv_esc, "SERVER"),
        ConfirmAction::PoboxEscalation { confirmed: true }
    );

    // 5. OwnerDeviceAdd requires y/yes.
    let dev_add = PendingConfirmation::OwnerDeviceAdd {
        pen_slug: "homepen".to_owned(),
        msg_id_hex: "02".repeat(16),
        authoritative_handle: "alice".to_owned(),
        requester_device_name: "laptop".to_owned(),
        new_device_name: "phone".to_owned(),
        fingerprint: "1111:2222:3333:4444".to_owned(),
    };
    assert_eq!(
        evaluate_confirmation(&dev_add, "y"),
        ConfirmAction::OwnerDeviceAdd { confirmed: true }
    );
    assert_eq!(
        evaluate_confirmation(&dev_add, "YES"),
        ConfirmAction::OwnerDeviceAdd { confirmed: true }
    );
    assert_eq!(
        evaluate_confirmation(&dev_add, "n"),
        ConfirmAction::OwnerDeviceAdd { confirmed: false }
    );
}

#[test]
fn bracketed_paste_blocks_confirm_rejects_multiline_and_sanitizes_single_line() {
    let t0 = Instant::now();

    // 1. Blocked completely during active confirmation.
    let mut state = sample_populated_state();
    state.install_confirmation_at(
        PendingConfirmation::Kick {
            pen_slug: "homepen".to_owned(),
            target_summary: "alice / laptop".to_owned(),
            device_pubkeys: vec![Ed25519PublicKey([0x44; 32])],
        },
        t0,
    );
    handle_paste_event(&mut state, "y");
    assert!(state.input.is_empty());
    assert!(
        state
            .log_lines
            .iter()
            .any(|l| l.text.contains("Paste disabled during confirmation"))
    );

    // 2. Multi-line paste ("\ry\r") rejected completely.
    let mut state = sample_populated_state();
    handle_paste_event(&mut state, "\ry\r");
    assert!(state.input.is_empty());
    assert!(
        state
            .log_lines
            .iter()
            .any(|l| l.text.contains("Multi-line paste rejected"))
    );

    // 3. Single-line paste sanitized & inserted at cursor without submitting.
    let mut state = sample_populated_state();
    handle_paste_event(&mut state, "/pen \x1b[31mhome\u{200b}pen");
    assert_eq!(state.input, "/pen home\\u{200b}pen");
    assert_eq!(state.cursor, state.input.len());
}

#[test]
fn format_safe_error_preserves_trusted_suffix_after_unterminated_osc() {
    let err = "\x1b]52;c;unterminated_payload";
    let formatted = format_safe_error("Sync failed", err);
    assert_eq!(formatted, "Sync failed: ");
    let with_suffix = format!("Sync failed ({}) — retry later", sanitize_single_line(err));
    assert!(
        with_suffix.ends_with(" — retry later"),
        "trusted suffix swallowed: {with_suffix:?}"
    );
    let mut state = sample_populated_state();
    state.push_log(LogLevel::Error, &with_suffix);
    assert_eq!(state.log_lines.last().unwrap().text, with_suffix);
}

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

    let captured = rx.try_recv().expect("expected routed log line");
    assert_eq!(captured, "WARN test event");
}

#[tokio::test]
async fn bare_digit_types_and_alt_digit_switches_pen() {
    use crossterm::event::{KeyCode, KeyModifiers};

    let cfg = crate::config::HogmanConfig::default();
    let dir = std::path::PathBuf::from("/tmp/hogman-tui-test-nonexistent");
    let ctx = CommandContext {
        state_dir: &dir,
        using_default_state_dir: false,
        allow_insecure_http: false,
        config: &cfg,
    };

    let now = Instant::now();

    // 1. Pressing bare '2' on an empty prompt with no pending_confirm types '2' (never jumps pens).
    let mut state = sample_multi_pen_state();
    let outcome = handle_key_event_at(
        &mut state,
        &ctx,
        KeyCode::Char('2'),
        KeyModifiers::NONE,
        now,
    )
    .await;
    assert_eq!(outcome, CommandOutcome::None);
    assert_eq!(state.active_pen.as_deref(), Some("pen-a"));
    assert_eq!(state.input, "2");

    // 2. Pressing '2' when pending_confirm is active inserts '2' and does NOT switch pens.
    let mut state = sample_multi_pen_state();
    state.install_confirmation_at(
        PendingConfirmation::DoorKnock {
            knock_id: "01".repeat(16),
            door_id_hex: "02".repeat(16),
            door_kind: DoorKind::JoinPen,
            pen_slug: "pen-a".to_owned(),
            handle: "alice".to_owned(),
            device_name: "laptop".to_owned(),
            fingerprint: "1122:3344:5566:7788".to_owned(),
            wants_host: false,
            sas_code: "957-115".to_owned(),
            is_owner_own_device: false,
            from_live_door: true,
        },
        now,
    );
    let outcome = handle_key_event_at(
        &mut state,
        &ctx,
        KeyCode::Char('2'),
        KeyModifiers::NONE,
        now,
    )
    .await;
    assert_eq!(outcome, CommandOutcome::None);
    assert_eq!(state.active_pen.as_deref(), Some("pen-a"));
    assert_eq!(state.input, "2");

    // 3. Tab / BackTab / Alt+2 switch when no confirmation is pending.
    let mut state = sample_multi_pen_state();
    let outcome =
        handle_key_event_at(&mut state, &ctx, KeyCode::Tab, KeyModifiers::NONE, now).await;
    assert_eq!(outcome, CommandOutcome::RefreshSnapshot);
    assert_eq!(state.active_pen.as_deref(), Some("pen-b"));

    let outcome =
        handle_key_event_at(&mut state, &ctx, KeyCode::BackTab, KeyModifiers::SHIFT, now).await;
    assert_eq!(outcome, CommandOutcome::RefreshSnapshot);
    assert_eq!(state.active_pen.as_deref(), Some("pen-a"));

    state.insert_char('x');
    let outcome =
        handle_key_event_at(&mut state, &ctx, KeyCode::Char('2'), KeyModifiers::ALT, now).await;
    assert_eq!(outcome, CommandOutcome::RefreshSnapshot);
    assert_eq!(state.active_pen.as_deref(), Some("pen-b"));
    assert_eq!(state.input, "x");
}

#[test]
fn n1_panic_flag_check_returns_err() {
    assert!(check_tui_panicked(false).is_ok());
    let err = check_tui_panicked(true).expect_err("panicked flag must return Err");
    assert!(err.to_string().contains("internal panic"));
}

#[test]
fn n3_input_and_paste_cap_enforces_4kib_with_single_warning() {
    // 1. insert_char enforces MAX_INPUT_BYTES and warns only once per saturation.
    let mut state = sample_populated_state();
    let start_logs = state.log_lines.len();
    for _ in 0..MAX_INPUT_BYTES {
        assert!(state.insert_char('a'));
    }
    assert_eq!(state.input.len(), MAX_INPUT_BYTES);
    assert!(!state.insert_char('b'));
    assert!(!state.insert_char('c'));
    assert!(!state.insert_char('d'));
    assert_eq!(state.input.len(), MAX_INPUT_BYTES);
    let cap_warnings = state.log_lines[start_logs..]
        .iter()
        .filter(|l| l.text.contains("Input limit reached"))
        .count();
    assert_eq!(
        cap_warnings, 1,
        "expected single warning on repeated cap hits"
    );

    // 2. Oversized paste rejected before unbounded sanitize_single_line allocation.
    let mut state = sample_populated_state();
    let huge = format!("{}{}", "x".repeat(MAX_INPUT_BYTES + 1), "\x1b[31m");
    handle_paste_event(&mut state, &huge);
    assert!(state.input.is_empty());
    assert!(
        state
            .log_lines
            .iter()
            .any(|l| l.text.contains("Paste rejected"))
    );

    // 3. Expansion bomb (3-byte U+200B -> 8-byte "\u{200b}") rejected post-sanitize.
    let mut state = sample_populated_state();
    let zwsp_bomb = "\u{200b}".repeat(600);
    assert!(zwsp_bomb.len() <= MAX_INPUT_BYTES);
    handle_paste_event(&mut state, &zwsp_bomb);
    assert!(state.input.is_empty());
    assert!(
        state
            .log_lines
            .iter()
            .any(|l| l.text.contains("Paste rejected"))
    );
}

#[test]
fn n4_in_flight_commit_warning_and_state_handling() {
    let mut state = sample_populated_state();
    assert_eq!(state.in_flight_commit, None);
    state.in_flight_commit = Some("approve");
    assert_eq!(
        format_in_flight_interrupt_warning(state.in_flight_commit.unwrap()),
        "Interrupted during approve; run `hogman sync` to reconcile local state."
    );
    state.in_flight_commit = Some("door approve");
    assert_eq!(
        format_in_flight_interrupt_warning(state.in_flight_commit.unwrap()),
        "Interrupted during door approve; run `hogman sync` to reconcile local state."
    );
    state.in_flight_commit = None;
    assert_eq!(state.in_flight_commit, None);
}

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
        assert_eq!(
            build_validated_share_https_url(bad_fqdn),
            None,
            "expected fqdn rejected: {bad_fqdn:?}"
        );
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
        assert!(
            !validate_osc8_https_url(bad_url),
            "expected url rejected: {bad_url:?}"
        );
    }

    // Valid link emits exact OSC 8 open/label/close sequence.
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
    let expected = format!("\x1b]8;;{url}\x1b\\{url}\x1b]8;;\x1b\\");
    assert!(
        emitted.contains(&expected),
        "expected {expected:?} in {emitted:?}"
    );

    // Mismatched label != url or invalid URL emits nothing.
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
fn osc8_omitted_when_truncated_or_occluded_and_zero_esc_in_buffer() {
    let theme = Theme::amber();
    let state = sample_populated_state();
    // Share URL "https://photos--homepen.p.example.net" is 37 bytes; at width 140 rail inner fits it.
    let (term_wide, out_wide) = render_with_output_to_terminal(140, 30, &state, &theme);
    assert!(
        out_wide
            .links
            .iter()
            .any(|l| l.url == "https://photos--homepen.p.example.net"),
        "expected OSC 8 link when un-truncated: {:?}",
        out_wide.links
    );
    assert!(
        !buffer_text(&term_wide).contains('\x1b'),
        "ESC must never appear inside Ratatui Buffer cells"
    );

    // At width 80, left rail is 24 cols (inner 22 cols) -> full URL cannot fit, MUST be omitted.
    let (term_narrow, out_narrow) = render_with_output_to_terminal(80, 24, &state, &theme);
    assert!(
        out_narrow.links.is_empty(),
        "expected truncated OSC 8 link to be omitted: {:?}",
        out_narrow.links
    );
    assert!(!buffer_text(&term_narrow).contains('\x1b'));

    // With Ctrl-A overlay open at width 140, occluded links are dropped.
    let mut overlay_state = sample_populated_state();
    overlay_state.open_admin_overlay();
    let (term_ov, out_ov) = render_with_output_to_terminal(140, 30, &overlay_state, &theme);
    let popup = out_ov.overlay_rect.expect("overlay rect");
    for link in &out_ov.links {
        let end = link.x.saturating_add(link.label.len() as u16);
        let hits =
            link.y >= popup.y && link.y < popup.bottom() && link.x < popup.right() && end > popup.x;
        assert!(!hits, "link {link:?} leaked over overlay {popup:?}");
    }
    assert!(!buffer_text(&term_ov).contains('\x1b'));
}

#[test]
fn admin_overlay_renders_sections_and_hides_pending_from_non_owner() {
    let theme = Theme::amber();
    let mut owner_state = sample_populated_state();
    owner_state.open_admin_overlay();

    let term_owner = render_to_terminal(100, 30, &owner_state, &theme);
    let owner_text = buffer_text(&term_owner);
    assert!(owner_text.contains("Members & Devices"));
    assert!(owner_text.contains("Servers & Shares"));
    assert!(owner_text.contains("Pending Approvals"));

    // Non-owner does not see Pending Approvals section or pending badge in top bar.
    let mut member_state = sample_populated_state();
    member_state.snapshot.status = Some(sample_status_report(&[("homepen", false)]));
    member_state.open_admin_overlay();
    let term_mem = render_to_terminal(100, 30, &member_state, &theme);
    let mem_text = buffer_text(&term_mem);
    assert!(!mem_text.contains("Pending Approvals"));
    assert!(!mem_text.contains("1 pending"));
}

#[tokio::test]
async fn admin_overlay_keys_and_mouse_fill_input_and_confirm_ignores_mouse() {
    use crossterm::event::{KeyCode, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};

    let cfg = crate::config::HogmanConfig::default();
    let dir = std::path::PathBuf::from("/tmp/hogman-tui-test-nonexistent");
    let ctx = CommandContext {
        state_dir: &dir,
        using_default_state_dir: false,
        allow_insecure_http: false,
        config: &cfg,
    };
    let now = Instant::now();
    let theme = Theme::amber();

    // 1. Ctrl-A opens, Down moves to second member, Enter strictly fills state.input & closes.
    let mut state = sample_populated_state();
    assert_eq!(
        handle_key_event_at(
            &mut state,
            &ctx,
            KeyCode::Char('a'),
            KeyModifiers::CONTROL,
            now
        )
        .await,
        CommandOutcome::None
    );
    assert!(state.admin_overlay_open);
    let _ = handle_key_event_at(&mut state, &ctx, KeyCode::Down, KeyModifiers::NONE, now).await;
    assert_eq!(state.admin_selected, 1);
    let outcome =
        handle_key_event_at(&mut state, &ctx, KeyCode::Enter, KeyModifiers::NONE, now).await;
    assert_eq!(outcome, CommandOutcome::None);
    assert!(!state.admin_overlay_open);
    assert_eq!(state.input, "/kick bob --device nas-box");
    assert!(state.pending_confirm.is_none());

    // 2. Esc closes overlay without modifying input.
    assert!(state.set_input_text("draft".to_owned(), now));
    let _ = handle_key_event_at(
        &mut state,
        &ctx,
        KeyCode::Char('a'),
        KeyModifiers::CONTROL,
        now,
    )
    .await;
    assert!(state.admin_overlay_open);
    let _ = handle_key_event_at(&mut state, &ctx, KeyCode::Esc, KeyModifiers::NONE, now).await;
    assert!(!state.admin_overlay_open);
    assert_eq!(state.input, "draft");

    // 3. Mouse click on overlay row strictly fills input and closes.
    let mut state = sample_populated_state();
    state.open_admin_overlay();
    let (_, out) = render_with_output_to_terminal(100, 30, &state, &theme);
    let first_row = out
        .hit_targets
        .iter()
        .find_map(|t| match t {
            HitTarget::AdminOverlayRow { rect, key }
                if key == &format!("member:{}", "aa".repeat(32)) =>
            {
                Some(*rect)
            }
            _ => None,
        })
        .expect("overlay row hit target");
    let click = MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: first_row.x,
        row: first_row.y,
        modifiers: KeyModifiers::NONE,
    };
    assert_eq!(
        handle_mouse_event_at(&mut state, click, &out, now),
        CommandOutcome::None
    );
    assert!(!state.admin_overlay_open);
    assert_eq!(state.input, "/kick alice --device laptop");

    // 4. Pen tab click switches pen when no confirmation is active, ignored when pending_confirm.
    let mut state = sample_multi_pen_state();
    let (_, out) = render_with_output_to_terminal(80, 24, &state, &theme);
    let tab2 = out
        .hit_targets
        .iter()
        .find_map(|t| match t {
            HitTarget::PenTab { rect, pen_slug } if pen_slug == "pen-b" => Some(*rect),
            _ => None,
        })
        .expect("pen tab 2 hit target");
    let tab_click = MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: tab2.x,
        row: tab2.y,
        modifiers: KeyModifiers::NONE,
    };
    assert_eq!(
        handle_mouse_event(&mut state, tab_click, &out),
        CommandOutcome::RefreshSnapshot
    );
    assert_eq!(state.active_pen.as_deref(), Some("pen-b"));

    // Reset to pen-a and install confirmation: mouse click AND Ctrl-A must be ignored.
    state.select_pen("pen-a");
    state.install_confirmation_at(
        PendingConfirmation::DoorKnock {
            knock_id: "01".repeat(16),
            door_id_hex: "02".repeat(16),
            door_kind: DoorKind::JoinPen,
            pen_slug: "pen-a".to_owned(),
            handle: "alice".to_owned(),
            device_name: "laptop".to_owned(),
            fingerprint: "1122:3344:5566:7788".to_owned(),
            wants_host: false,
            sas_code: "957-115".to_owned(),
            is_owner_own_device: false,
            from_live_door: true,
        },
        now,
    );
    assert_eq!(
        handle_mouse_event(&mut state, tab_click, &out),
        CommandOutcome::None
    );
    assert_eq!(state.active_pen.as_deref(), Some("pen-a"));
    let _ = handle_key_event_at(
        &mut state,
        &ctx,
        KeyCode::Char('a'),
        KeyModifiers::CONTROL,
        now,
    )
    .await;
    assert!(!state.admin_overlay_open);
}

#[tokio::test]
async fn overlay_enter_fill_debounces_immediate_submit_and_rejects_oversize_template() {
    use crossterm::event::{KeyCode, KeyModifiers};

    let cfg = crate::config::HogmanConfig::default();
    let dir = std::path::PathBuf::from("/tmp/hogman-tui-test-nonexistent");
    let ctx = CommandContext {
        state_dir: &dir,
        using_default_state_dir: false,
        allow_insecure_http: false,
        config: &cfg,
    };
    let t0 = Instant::now();

    let mut state = sample_populated_state();
    state.snapshot.dashboard.pens[0].shares = vec![AdminShareView {
        share_slug: "immich".to_owned(),
        fqdn: "immich--homepen.p.example.net".to_owned(),
        display_name: "Immich".to_owned(),
        cert_status: Some("ready".to_owned()),
    }];

    // Open overlay, move to the `immich` share row (after 2 members -> index 2), press Enter.
    assert!(state.open_admin_overlay());
    state.admin_select_next();
    state.admin_select_next();
    assert_eq!(
        state.admin_selected_key.as_deref(),
        Some("share:immich--homepen.p.example.net")
    );
    let outcome =
        handle_key_event_at(&mut state, &ctx, KeyCode::Enter, KeyModifiers::NONE, t0).await;
    assert_eq!(outcome, CommandOutcome::None);
    assert!(!state.admin_overlay_open);
    assert_eq!(state.input, "/unshare immich");
    assert_eq!(state.input_filled_at, Some(t0));

    // Immediate second Enter (< 500ms) MUST NOT execute or clear state.input.
    let outcome_early = handle_key_event_at(
        &mut state,
        &ctx,
        KeyCode::Enter,
        KeyModifiers::NONE,
        t0 + Duration::from_millis(100),
    )
    .await;
    assert_eq!(outcome_early, CommandOutcome::None);
    assert_eq!(state.input, "/unshare immich");
    assert_eq!(state.history.len(), 0);

    // After >= 500ms, Enter submits cleanly and clears input_filled_at.
    let outcome_ready = handle_key_event_at(
        &mut state,
        &ctx,
        KeyCode::Enter,
        KeyModifiers::NONE,
        t0 + CONFIRM_ENTER_DEBOUNCE,
    )
    .await;
    assert_eq!(outcome_ready, CommandOutcome::None);
    assert!(state.input.is_empty());
    assert!(state.input_filled_at.is_none());
    assert_eq!(state.history, vec!["/unshare immich".to_owned()]);

    // L1: set_input_text rejects (> MAX_INPUT_BYTES) without truncating or overwriting input.
    assert!(state.set_input_text("keep-me".to_owned(), t0));
    let before_cursor = state.cursor;
    let oversized = "x".repeat(MAX_INPUT_BYTES + 10);
    assert!(!state.set_input_text(oversized, t0 + Duration::from_secs(1)));
    assert_eq!(state.input, "keep-me");
    assert_eq!(state.cursor, before_cursor);
    assert!(state.log_lines.iter().any(|l| {
        l.level == LogLevel::Warn
            && l.text
                .contains("Command template exceeded 4096-byte input limit; rejected.")
    }));
}

#[tokio::test]
async fn admin_overlay_and_pen_tabs_track_stable_keys_across_reorders_and_removals() {
    use crossterm::event::{KeyCode, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};

    let cfg = crate::config::HogmanConfig::default();
    let dir = std::path::PathBuf::from("/tmp/hogman-tui-test-nonexistent");
    let ctx = CommandContext {
        state_dir: &dir,
        using_default_state_dir: false,
        allow_insecure_http: false,
        config: &cfg,
    };
    let now = Instant::now();
    let theme = Theme::amber();

    let share_a = AdminShareView {
        share_slug: "alpha".to_owned(),
        fqdn: "alpha--homepen.p.example.net".to_owned(),
        display_name: "Alpha".to_owned(),
        cert_status: Some("ready".to_owned()),
    };
    let share_b = AdminShareView {
        share_slug: "beta".to_owned(),
        fqdn: "beta--homepen.p.example.net".to_owned(),
        display_name: "Beta".to_owned(),
        cert_status: Some("ready".to_owned()),
    };

    // 1. Render overlay with [alpha, beta], then reorder snapshot to [beta, alpha] and click alpha's HitTarget.
    let mut state = sample_populated_state();
    state.snapshot.dashboard.pens[0].shares = vec![share_a.clone(), share_b.clone()];
    state.open_admin_overlay();
    let (_, out) = render_with_output_to_terminal(100, 30, &state, &theme);
    let alpha_rect = out
        .hit_targets
        .iter()
        .find_map(|t| match t {
            HitTarget::AdminOverlayRow { rect, key }
                if key == "share:alpha--homepen.p.example.net" =>
            {
                Some(*rect)
            }
            _ => None,
        })
        .expect("alpha overlay hit target");

    let mut reordered = state.snapshot.clone();
    reordered.dashboard.pens[0].shares = vec![share_b.clone(), share_a.clone()];
    state.apply_snapshot(reordered);

    let click_alpha = MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: alpha_rect.x,
        row: alpha_rect.y,
        modifiers: KeyModifiers::NONE,
    };
    assert_eq!(
        handle_mouse_event_at(&mut state, click_alpha, &out, now),
        CommandOutcome::None
    );
    assert_eq!(state.input, "/unshare alpha");

    // 2. Keyboard selection tracks stable key across reorder on apply_snapshot.
    state.take_input();
    state.open_admin_overlay();
    state.admin_select_home();
    // Move to index 2 (currently share_b in [m1, m2, share_b, share_a]).
    state.admin_select_next();
    state.admin_select_next();
    assert_eq!(
        state.admin_selected_key.as_deref(),
        Some("share:beta--homepen.p.example.net")
    );
    let mut reordered_back = state.snapshot.clone();
    reordered_back.dashboard.pens[0].shares = vec![share_a.clone(), share_b.clone()];
    state.apply_snapshot(reordered_back);
    assert_eq!(state.admin_selected, 3);
    assert_eq!(
        state.admin_selected_key.as_deref(),
        Some("share:beta--homepen.p.example.net")
    );
    let _ = handle_key_event_at(&mut state, &ctx, KeyCode::Enter, KeyModifiers::NONE, now).await;
    assert_eq!(state.input, "/unshare beta");

    // 3. Removing the selected share refuses on Enter rather than filling the wrong item.
    state.take_input();
    state.open_admin_overlay();
    assert_eq!(
        state.admin_selected_key.as_deref(),
        Some("share:beta--homepen.p.example.net")
    );
    let mut removed = state.snapshot.clone();
    removed.dashboard.pens[0].shares = vec![share_a];
    state.apply_snapshot(removed);
    let _ = handle_key_event_at(&mut state, &ctx, KeyCode::Enter, KeyModifiers::NONE, now).await;
    assert!(
        state.input.is_empty(),
        "removed key must never fill another row"
    );
    assert!(state.log_lines.iter().any(|l| {
        l.text
            .contains("Selection changed after refresh — try again.")
    }));

    // 4. Removing a pen tab between render and click refuses safely.
    let mut mp = sample_multi_pen_state();
    let (_, mp_out) = render_with_output_to_terminal(80, 24, &mp, &theme);
    let tab_b = mp_out
        .hit_targets
        .iter()
        .find_map(|t| match t {
            HitTarget::PenTab { rect, pen_slug } if pen_slug == "pen-b" => Some(*rect),
            _ => None,
        })
        .expect("pen-b tab target");
    let mut mp_removed = mp.snapshot.clone();
    mp_removed.dashboard.pens.retain(|p| p.pen_slug != "pen-b");
    mp.apply_snapshot(mp_removed);
    let click_tab_b = MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: tab_b.x,
        row: tab_b.y,
        modifiers: KeyModifiers::NONE,
    };
    assert_eq!(
        handle_mouse_event_at(&mut mp, click_tab_b, &mp_out, now),
        CommandOutcome::None
    );
    assert_eq!(mp.active_pen.as_deref(), Some("pen-a"));
    assert!(mp.log_lines.iter().any(|l| {
        l.text
            .contains("Selection changed after refresh — try again.")
    }));
}

#[test]
fn top_bar_shows_self_revoke_gmk_warning_for_owner_only() {
    let theme = Theme::amber();

    // Owner with 1 self-revoke since last GMK rotation sees the badge.
    let mut owner_state = sample_multi_pen_state();
    owner_state.snapshot.status.as_mut().unwrap().pens[0].self_revokes_since_gmk_rotation = 1;
    let owner_text = buffer_text(&render_to_terminal(120, 24, &owner_state, &theme));
    assert!(
        owner_text.contains("1 left (GMK unrotated)"),
        "expected GMK unrotated warning for owner, got:\n{owner_text}"
    );

    // Owner with 0 self-revokes does not see the badge.
    owner_state.snapshot.status.as_mut().unwrap().pens[0].self_revokes_since_gmk_rotation = 0;
    let zero_text = buffer_text(&render_to_terminal(120, 24, &owner_state, &theme));
    assert!(
        !zero_text.contains("GMK unrotated"),
        "unexpected GMK unrotated warning when count is 0:\n{zero_text}"
    );

    // Non-owner does not see the badge even if the status field were populated.
    let mut member_state = sample_multi_pen_state();
    member_state.active_pen = Some("pen-b".to_owned());
    member_state.snapshot.status.as_mut().unwrap().pens[1].is_owner = false;
    member_state.snapshot.status.as_mut().unwrap().pens[1].self_revokes_since_gmk_rotation = 2;
    let member_text = buffer_text(&render_to_terminal(120, 24, &member_state, &theme));
    assert!(
        !member_text.contains("GMK unrotated"),
        "unexpected GMK unrotated warning for non-owner:\n{member_text}"
    );
}

#[tokio::test]
async fn broken_client_state_surfaces_error_banner_never_misleading_no_pen() {
    use super::commands::execute_slash_command;
    use super::state::load_tui_snapshot;

    let rnd: [u8; 8] = hogman_dag::crypto::random_bytes().expect("rng");
    let state_dir = std::env::temp_dir().join(format!("hm-tui-broken-state-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&state_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let state_file = state_dir.join("client_state.json");
    // Simulate broken / incompatible local client_state.json (e.g. corrupt or legacy schema).
    std::fs::write(&state_file, b"{ not valid json").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&state_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let cfg = crate::config::HogmanConfig::default();
    let snap = load_tui_snapshot(&state_dir, false, false, &cfg, None, false, false).await;
    assert!(
        snap.state_error
            .as_deref()
            .is_some_and(|e| e.contains("corrupt client_state.json")),
        "expected corrupt client_state.json state_error, got: {:?}",
        snap.state_error
    );

    let mut state = TuiState::new(None, snap.clone());
    state.record_snapshot_diagnostics(None, &[]);
    assert!(
        state
            .log_lines
            .iter()
            .any(|l| l.level == LogLevel::Error && l.text.contains("corrupt client_state.json")),
        "startup diagnostics must log the state error: {:?}",
        state.log_lines
    );

    // Identical refresh must not spam duplicate error log lines.
    let before_len = state.log_lines.len();
    state.apply_snapshot(snap.clone());
    assert_eq!(
        state.log_lines.len(),
        before_len,
        "identical refresh must not spam duplicate state error lines"
    );

    // Rendering must show STATE ERROR banner and MUST NOT mislead with `(no pen)` / `Pens: (none)`.
    let theme = Theme::amber();
    let term = render_to_terminal(120, 28, &state, &theme);
    let text = buffer_text(&term);
    assert!(text.contains("STATE ERROR"), "missing STATE ERROR:\n{text}");
    assert!(
        text.contains("State Error"),
        "missing State Error banner:\n{text}"
    );
    assert!(
        text.contains("corrupt client_state.json"),
        "missing exact cause in banner:\n{text}"
    );
    assert!(
        text.contains("hogman doctor"),
        "missing recovery guidance in banner:\n{text}"
    );
    assert!(
        !text.contains("(no pen)"),
        "must not display misleading `(no pen)` on state load error:\n{text}"
    );
    assert!(
        !text.contains("Pens: (none)"),
        "must not display misleading `Pens: (none)` on state load error:\n{text}"
    );
    assert!(
        !text.contains("(no pen selected)"),
        "must not display misleading `(no pen selected)` on state load error:\n{text}"
    );

    // Small terminal with error banner must not panic.
    let _ = render_to_terminal(30, 8, &state, &theme);

    // Slash commands (/status, /pen, /share) surface the state error instead of empty state.
    let ctx = CommandContext {
        state_dir: &state_dir,
        using_default_state_dir: false,
        allow_insecure_http: false,
        config: &cfg,
    };
    state.log_lines.clear();
    let _ = execute_slash_command(&mut state, &ctx, SlashCommand::Status).await;
    let _ = execute_slash_command(&mut state, &ctx, SlashCommand::Pen { slug: None }).await;
    let _ = execute_slash_command(&mut state, &ctx, SlashCommand::ShareList).await;
    assert_eq!(
        state
            .log_lines
            .iter()
            .filter(|l| l.level == LogLevel::Error && l.text.contains("corrupt client_state.json"))
            .count(),
        3,
        "all three commands must surface the actual state error: {:?}",
        state.log_lines
    );

    // Recovery transition logs clean recovery when state loads again.
    state.apply_snapshot(TuiSnapshot::default());
    assert!(
        state
            .log_lines
            .iter()
            .any(|l| l.level == LogLevel::Ok && l.text.contains("Local state loaded cleanly")),
        "expected recovery log line: {:?}",
        state.log_lines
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
    let term = render_to_terminal(120, 26, &state, &Theme::amber());
    let text = buffer_text(&term);
    assert!(
        !text.contains('\x1b'),
        "ANSI escapes must never leak into warning banner"
    );
    assert!(
        text.contains("Diagnostics Warning")
            && text.contains("failed loading authority log")
            && text.contains("+1 more"),
        "expected sanitized warning banner, got:\n{text}"
    );
}

struct PoboxTuiFixture {
    _owner_dir: std::path::PathBuf,
    state_dir: std::path::PathBuf,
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
    let owner_dir = std::env::temp_dir().join(format!("hm-vt100-pobox-{tag}-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&owner_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&owner_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let mut owner_store = ClientStore::open(owner_dir.clone()).unwrap();
    let owner_kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();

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

    // Add an existing member device (`alice` / `alice-laptop`) so owner-lane device-add can be tested.
    let sk_member = Ed25519SecretKey::generate().unwrap();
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

    let mut rec = PenClientRecord::new_active(
        group_id,
        auth_state.genesis_hash(),
        "farm".to_owned(),
        "p.example.net".to_owned(),
        sk_owner_dev.public_key(),
        sk_owner.public_key(),
        rec_bundle.pk_recovery,
        1,
        1,
        1,
        auth_state.head_seq(),
        auth_state.head_hash(),
        registry_url.clone(),
        vec![url::Url::parse("https://relay.example").unwrap()],
        Some(dir_snap),
    );
    rec.owner_signed_relay_urls = vec![url::Url::parse("https://relay.example").unwrap()];
    rec.directory_seq = 1;
    rec.record_verified_authority_head(&auth_state);
    owner_store.upsert_pen(rec).unwrap();
    owner_store.save_pen_authority_log(&auth_state).unwrap();
    store_owner_secret_key(&owner_kc, group_id, &sk_owner).unwrap();
    store_owner_kem_keypair(&owner_kc, group_id, &owner_kp).unwrap();
    store_pen_gmk(&owner_kc, group_id, &gmk).unwrap();
    store_device_hybrid_kem(&owner_kc, group_id, &owner_dev_kem).unwrap();

    PoboxTuiFixture {
        _owner_dir: owner_dir.clone(),
        state_dir: owner_dir,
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
async fn vt100_pobox_open_approve_escalations_and_close_end_to_end() {
    use super::commands::{execute_pending_confirmation, execute_slash_command};
    use super::pobox_door::{PoboxDoorController, parse_door_id_hex};
    use super::state::load_tui_snapshot;

    let fx = setup_pobox_tui_fixture("e2e").await;
    let cfg = crate::config::HogmanConfig::default();
    let ctx = CommandContext {
        state_dir: &fx.state_dir,
        using_default_state_dir: false,
        allow_insecure_http: true,
        config: &cfg,
    };
    let snap =
        load_tui_snapshot(&fx.state_dir, false, true, &cfg, Some("farm"), false, false).await;
    let mut state = TuiState::new(Some("farm".to_owned()), snap);
    let mut door = PoboxDoorController::new(fx.state_dir.clone(), true)
        .with_poll_interval(Duration::from_millis(25));

    // 1. `/open --for 10m --max-drops 10` opens a real PO Box door on the mock registry.
    let open_cmd = parse_slash_command("/open --for 10m --max-drops 10").unwrap();
    let outcome = execute_slash_command(&mut state, &ctx, open_cmd).await;
    apply_outcome(&mut state, &ctx, &mut door, outcome)
        .await
        .unwrap();
    let active_door = state.active_door.clone().expect("active PO Box door");
    assert!(active_door.door_code.starts_with("hgd1."));
    let door_id = parse_door_id_hex(&active_door.window_id_hex).unwrap();
    assert!(
        fx.mock
            .lock()
            .unwrap()
            .doors
            .contains_key(&active_door.window_id_hex)
    );

    // 2. Personal knock arrives -> live poller delivers DoorEvent::Updated; SAS MUST NEVER render.
    let carol = submit_test_join_knock(
        &fx.registry_url,
        &active_door.door_code,
        "carol",
        "carol-phone",
        false,
    )
    .await;

    let mut delivered = false;
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        drain_door_events_at(&mut state, &mut door, Instant::now());
        if matches!(
            state.pending_confirm,
            Some(PendingConfirmation::DoorKnock {
                from_live_door: true,
                ..
            })
        ) {
            delivered = true;
            break;
        }
    }
    assert!(
        delivered,
        "expected live poller to surface carol's door knock"
    );

    let rendered = buffer_text(&render_to_terminal(120, 30, &state, &Theme::amber()));
    let carol_compact = carol.sas.replace('-', "");
    assert!(
        !rendered.contains(&carol.sas) && !rendered.contains(&carol_compact),
        "expected SAS MUST NEVER appear on screen:\n{rendered}"
    );

    // 3. Wrong SAS declines cleanly (does not commit to Layer-0).
    let outcome = execute_pending_confirmation(&mut state, &ctx, "000-000").await;
    apply_outcome(&mut state, &ctx, &mut door, outcome)
        .await
        .unwrap();
    assert_eq!(fx.mock.lock().unwrap().entries.len(), 2);
    assert!(state.active_door.is_some());

    // 4. Submit personal (`dave`), server (`bob`), and owner-handle collision (`owner`) knocks.
    let dave = submit_test_join_knock(
        &fx.registry_url,
        &active_door.door_code,
        "dave",
        "dave-laptop",
        false,
    )
    .await;
    let bob_srv = submit_test_join_knock(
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

    // 5. `/approve list` lists pending drops without leaking any expected SAS code.
    state.log_lines.clear();
    let _ = execute_slash_command(&mut state, &ctx, SlashCommand::ApproveList).await;
    let list_output: String = state
        .log_lines
        .iter()
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(list_output.contains("dave / dave-laptop"));
    assert!(list_output.contains("bob / bob-srv (SERVER"));
    assert!(list_output.contains("[OWNER-HANDLE warning]"));
    for sas in [&carol.sas, &dave.sas, &bob_srv.sas, &owner_col.sas] {
        assert!(
            !list_output.contains(sas) && !list_output.contains(&sas.replace('-', "")),
            "SAS {sas} leaked in /approve list:\n{list_output}"
        );
    }

    // 6. `/approve <wrong>` logs error and appends nothing.
    let wrong_cmd = parse_slash_command("/approve 000-000").unwrap();
    let _ = execute_slash_command(&mut state, &ctx, wrong_cmd).await;
    assert_eq!(fx.mock.lock().unwrap().entries.len(), 2);

    // 7. `/approve <dave-sas>` commits personal device immediately (door stays open, max_drops=10).
    let dave_cmd = parse_slash_command(&format!("/approve {}", dave.sas)).unwrap();
    let outcome = execute_slash_command(&mut state, &ctx, dave_cmd).await;
    assert_eq!(outcome, CommandOutcome::RefreshSnapshot);
    assert_eq!(fx.mock.lock().unwrap().entries.len(), 3);
    assert!(matches!(
        &fx.mock.lock().unwrap().entries[2].1.body.op,
        hogman_dag::LogOp::AddDevice(op) if !op.is_host
    ));
    assert!(state.active_door.is_some());

    // 8. `/approve <bob-srv-sas>` MUST escalate to exact `SERVER` confirmation.
    let bob_cmd = parse_slash_command(&format!("/approve {}", bob_srv.sas)).unwrap();
    let _ = execute_slash_command(&mut state, &ctx, bob_cmd.clone()).await;
    assert!(matches!(
        state.pending_confirm,
        Some(PendingConfirmation::PoboxEscalation {
            required_token: "SERVER",
            ..
        })
    ));
    assert_eq!(fx.mock.lock().unwrap().entries.len(), 3);
    // Lowercase "server" is rejected.
    let _ = execute_pending_confirmation(&mut state, &ctx, "server").await;
    assert_eq!(fx.mock.lock().unwrap().entries.len(), 3);
    // Re-run and type exact "SERVER" -> commits AddDevice(is_host=true) + GrantCertAuthority.
    let _ = execute_slash_command(&mut state, &ctx, bob_cmd).await;
    let outcome = execute_pending_confirmation(&mut state, &ctx, "SERVER").await;
    assert_eq!(outcome, CommandOutcome::RefreshSnapshot);
    {
        let guard = fx.mock.lock().unwrap();
        assert_eq!(guard.entries.len(), 5, "expected AddDevice + CertGrant");
        assert!(matches!(
            &guard.entries[3].1.body.op,
            hogman_dag::LogOp::AddDevice(op) if op.is_host
        ));
        assert!(matches!(
            &guard.entries[4].1.body.op,
            hogman_dag::LogOp::IssueCertGrant(_)
        ));
    }

    // 9. `/approve <owner-collision-sas>` MUST escalate to exact `OWNER-HANDLE` and force host OFF.
    let col_cmd = parse_slash_command(&format!("/approve {}", owner_col.sas)).unwrap();
    let _ = execute_slash_command(&mut state, &ctx, col_cmd).await;
    assert!(matches!(
        state.pending_confirm,
        Some(PendingConfirmation::PoboxEscalation {
            required_token: "OWNER-HANDLE",
            ..
        })
    ));
    let outcome = execute_pending_confirmation(&mut state, &ctx, "OWNER-HANDLE").await;
    assert_eq!(outcome, CommandOutcome::RefreshSnapshot);
    {
        let guard = fx.mock.lock().unwrap();
        assert_eq!(
            guard.entries.len(),
            6,
            "owner-handle collision must NOT mint CertGrant"
        );
        assert!(matches!(
            &guard.entries[5].1.body.op,
            hogman_dag::LogOp::AddDevice(op) if !op.is_host
        ));
    }

    // 10. `/close` closes remote door, wipes local door secret, and clears active_door banner.
    let close_cmd = parse_slash_command("/close").unwrap();
    let outcome = execute_slash_command(&mut state, &ctx, close_cmd).await;
    apply_outcome(&mut state, &ctx, &mut door, outcome)
        .await
        .unwrap();
    assert!(state.active_door.is_none());
    assert_eq!(
        fx.mock.lock().unwrap().close_calls,
        vec![active_door.window_id_hex.clone()]
    );
    assert!(fx.mock.lock().unwrap().doors.is_empty());
    let kc = crate::state::LocalFileKeychain::open(fx.state_dir.join("keys")).unwrap();
    assert!(
        crate::state::load_door_secret(&kc, &door_id)
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn vt100_pobox_live_controller_resolve_knock_auto_closes_single_drop_door() {
    use super::commands::{execute_pending_confirmation, execute_slash_command};
    use super::pobox_door::{PoboxDoorController, parse_door_id_hex};
    use super::state::load_tui_snapshot;

    let fx = setup_pobox_tui_fixture("live-single").await;
    let cfg = crate::config::HogmanConfig::default();
    let ctx = CommandContext {
        state_dir: &fx.state_dir,
        using_default_state_dir: false,
        allow_insecure_http: true,
        config: &cfg,
    };
    let snap =
        load_tui_snapshot(&fx.state_dir, false, true, &cfg, Some("farm"), false, false).await;
    let mut state = TuiState::new(Some("farm".to_owned()), snap);
    let mut door = PoboxDoorController::new(fx.state_dir.clone(), true)
        .with_poll_interval(Duration::from_millis(25));

    // Explicitly request a single-drop door (`--max-drops 1`).
    let outcome = execute_slash_command(
        &mut state,
        &ctx,
        parse_slash_command("/open --max-drops 1").unwrap(),
    )
    .await;
    apply_outcome(&mut state, &ctx, &mut door, outcome)
        .await
        .unwrap();
    let active = state.active_door.clone().expect("active single-drop door");
    let door_id = parse_door_id_hex(&active.window_id_hex).unwrap();

    let erin = submit_test_join_knock(
        &fx.registry_url,
        &active.door_code,
        "erin",
        "erin-pad",
        false,
    )
    .await;
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        drain_door_events_at(&mut state, &mut door, Instant::now());
        if state.pending_confirm.is_some() {
            break;
        }
    }
    assert!(matches!(
        state.pending_confirm,
        Some(PendingConfirmation::DoorKnock {
            from_live_door: true,
            ..
        })
    ));

    let outcome = execute_pending_confirmation(&mut state, &ctx, &erin.sas).await;
    apply_outcome(&mut state, &ctx, &mut door, outcome)
        .await
        .unwrap();

    assert_eq!(fx.mock.lock().unwrap().entries.len(), 3);
    assert!(
        state.active_door.is_none(),
        "max_drops=1 door must auto-close"
    );
    assert_eq!(
        fx.mock.lock().unwrap().close_calls,
        vec![active.window_id_hex]
    );
    let kc = crate::state::LocalFileKeychain::open(fx.state_dir.join("keys")).unwrap();
    assert!(
        crate::state::load_door_secret(&kc, &door_id)
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn vt100_pobox_owner_device_add_interactive_approval() {
    use hogman_dag::pobox::{
        DeviceAddBody, KnockPayload, MailBody, MailScope, POBOX_ID_LEN, POBOX_VERSION,
        SignedMailPayload, seal_owner_mail,
    };
    use hogman_dag::{
        Ed25519SecretKey, Ed25519Signature, HybridKemKeyPair, SigAlg, compute_owner_ek_hash,
        sign_device_pop,
    };

    use super::commands::{execute_pending_confirmation, execute_slash_command};
    use super::state::load_tui_snapshot;

    let fx = setup_pobox_tui_fixture("owner-dev-add").await;
    let now = crate::ops::unix_now_secs();
    let owner_ek = fx.owner_kp.public_key().unwrap();
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();

    let new_dev_sk = Ed25519SecretKey::generate().unwrap();
    let new_dev_kp = HybridKemKeyPair::generate().unwrap();
    let new_dev_ek = new_dev_kp.public_key().unwrap();
    let mut knock = KnockPayload {
        version: POBOX_VERSION,
        door_id: [0x22; POBOX_ID_LEN],
        group_id: fx.group_id,
        opener_pubkey: fx.sk_member.public_key(),
        pk_device: new_dev_sk.public_key(),
        device_key_alg: SigAlg::Ed25519,
        ek_device: new_dev_ek.clone(),
        device_pop: sign_device_pop(&new_dev_sk, &fx.group_id, &new_dev_ek).unwrap(),
        handle: "spoofed-handle".to_owned(),
        device_name: "alice-phone".to_owned(),
        wants_host: false,
        sent_at_unix: now,
        sig: Ed25519Signature([0u8; 64]),
    };
    knock.sign(&new_dev_sk).unwrap();
    let msg_id = [0xb2; POBOX_ID_LEN];
    let mut mail = SignedMailPayload {
        version: POBOX_VERSION,
        group_id: fx.group_id,
        msg_id,
        sent_at_unix: now,
        sender_pubkey: fx.sk_member.public_key(),
        scope: MailScope::Owner { owner_epoch: 1 },
        body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
            knock_payload: knock,
        })),
        sig: Ed25519Signature([0u8; 64]),
    };
    mail.sign(&fx.sk_member).unwrap();
    let env = seal_owner_mail(&owner_ek, &owner_ek_hash, &mail).unwrap();
    fx.mock.lock().unwrap().owner_envelopes.push(env);

    let cfg = crate::config::HogmanConfig::default();
    let ctx = CommandContext {
        state_dir: &fx.state_dir,
        using_default_state_dir: false,
        allow_insecure_http: true,
        config: &cfg,
    };
    let snap =
        load_tui_snapshot(&fx.state_dir, false, true, &cfg, Some("farm"), false, false).await;
    let mut state = TuiState::new(Some("farm".to_owned()), snap);

    // `/approve list` shows authoritative handle `alice`, never `spoofed-handle`.
    let _ = execute_slash_command(&mut state, &ctx, SlashCommand::ApproveList).await;
    let joined: String = state
        .log_lines
        .iter()
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(joined.contains("[DeviceAdd] alice / alice-phone"));
    assert!(!joined.contains("spoofed-handle"));

    // `/approve` installs OwnerDeviceAdd confirmation; declining leaves Layer-0 untouched.
    let _ = execute_slash_command(&mut state, &ctx, SlashCommand::ApproveInteractive).await;
    assert!(matches!(
        state.pending_confirm,
        Some(PendingConfirmation::OwnerDeviceAdd {
            ref authoritative_handle,
            ..
        }) if authoritative_handle == "alice"
    ));
    let _ = execute_pending_confirmation(&mut state, &ctx, "n").await;
    assert_eq!(fx.mock.lock().unwrap().entries.len(), 2);
    assert!(fx.mock.lock().unwrap().acked_owner_ids.is_empty());

    // Re-running `/approve` and typing `yes` commits AddDevice + directory + acks owner lane.
    let _ = execute_slash_command(&mut state, &ctx, SlashCommand::ApproveInteractive).await;
    let outcome = execute_pending_confirmation(&mut state, &ctx, "yes").await;
    assert_eq!(outcome, CommandOutcome::RefreshSnapshot);
    assert_eq!(fx.mock.lock().unwrap().entries.len(), 3);
    assert_eq!(fx.mock.lock().unwrap().acked_owner_ids, vec![msg_id]);
}

#[tokio::test]
async fn vt100_surfaces_shell_opened_door_banner_and_closes_via_slash_close() {
    use super::commands::execute_slash_command;
    use super::pobox_door::PoboxDoorController;
    use super::state::load_tui_snapshot;

    let fx = setup_pobox_tui_fixture("persisted-banner").await;
    // Simulate `hogman open` run in a separate shell before `hogman vt100` starts.
    let mut store = crate::state::ClientStore::open(fx.state_dir.clone()).unwrap();
    let kc = crate::state::LocalFileKeychain::open(fx.state_dir.join("keys")).unwrap();
    let opened = crate::ops::pobox_door::open_pobox_door(&mut store, &kc, "farm", 3_600, 10, true)
        .await
        .unwrap();

    let cfg = crate::config::HogmanConfig::default();
    let ctx = CommandContext {
        state_dir: &fx.state_dir,
        using_default_state_dir: false,
        allow_insecure_http: true,
        config: &cfg,
    };
    let snap =
        load_tui_snapshot(&fx.state_dir, false, true, &cfg, Some("farm"), false, false).await;
    assert!(snap.open_doors_by_pen.contains_key("farm"));

    let mut state = TuiState::new(Some("farm".to_owned()), snap);
    assert!(state.active_door.is_none());
    let rendered = buffer_text(&render_to_terminal(120, 30, &state, &Theme::amber()));
    assert!(
        rendered.contains("[DOOR OPEN"),
        "missing [DOOR OPEN] badge/banner for shell-opened door:\n{rendered}"
    );
    assert!(
        rendered.contains("Pen 'farm' open") && rendered.contains("/close to stop"),
        "missing persisted open-door banner guidance:\n{rendered}"
    );

    // `/close` closes the shell-opened door cleanly and removes the `[DOOR OPEN]` banner.
    let mut door = PoboxDoorController::new(fx.state_dir.clone(), true);
    let outcome =
        execute_slash_command(&mut state, &ctx, parse_slash_command("/close").unwrap()).await;
    apply_outcome(&mut state, &ctx, &mut door, outcome)
        .await
        .unwrap();
    assert!(!state.snapshot.open_doors_by_pen.contains_key("farm"));
    assert!(fx.mock.lock().unwrap().doors.is_empty());
    assert!(
        crate::state::load_door_secret(&kc, &opened.door_id)
            .unwrap()
            .is_none()
    );
    let after = buffer_text(&render_to_terminal(120, 30, &state, &Theme::amber()));
    assert!(
        !after.contains("[DOOR OPEN"),
        "expected [DOOR OPEN] gone after /close:\n{after}"
    );
}

#[test]
fn vt100_enter_echoes_command_immediately_and_renders_wait_spinner() {
    use crossterm::event::{KeyCode, KeyModifiers};

    use super::app::{PreparedKeyAction, prepare_key_event_at};

    let mut state = sample_populated_state();
    for ch in "/open".chars() {
        state.insert_char(ch);
    }
    let action = prepare_key_event_at(
        &mut state,
        KeyCode::Enter,
        KeyModifiers::NONE,
        Instant::now(),
    );
    assert!(
        state.input.is_empty(),
        "input bar must clear immediately before network call"
    );
    assert!(
        state
            .log_lines
            .last()
            .is_some_and(|l| l.level == LogLevel::Command && l.text == "hogman> /open"),
        "command must move into terminal pane immediately: {:?}",
        state.log_lines
    );
    let busy_label = match action {
        PreparedKeyAction::RunSlash {
            cmd: SlashCommand::Open { .. },
            busy_label: Some(label),
        } => label,
        other => panic!("expected RunSlash(Open) with busy_label, got {other:?}"),
    };
    assert!(busy_label.contains("Opening door"));

    // Rendering with busy_status shows animated spinner line + working prompt and hides cursor.
    state.busy_status = Some((busy_label, 0));
    let (term0, out0) = render_with_output_to_terminal(100, 24, &state, &Theme::amber());
    let text0 = buffer_text(&term0);
    assert!(
        text0.contains("hogman> /open"),
        "missing echoed command:\n{text0}"
    );
    assert!(
        text0.contains("[|] Opening door for 'homepen'..."),
        "missing frame 0 spinner:\n{text0}"
    );
    assert!(
        text0.contains("working..."),
        "missing busy prompt:\n{text0}"
    );
    assert!(
        out0.cursor_pos.is_none(),
        "cursor should hide while working"
    );

    state.advance_spinner();
    let text1 = buffer_text(&render_to_terminal(100, 24, &state, &Theme::amber()));
    assert!(
        text1.contains("[/] Opening door for 'homepen'..."),
        "missing frame 1 spinner:\n{text1}"
    );
}
