//! Unit and `TestBackend` rendering tests for `hogman vt100`.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::style::Color;

use hogman_dag::Ed25519PublicKey;

use crate::cli::{PenStatusView, StatusReport};
use crate::daemon::{AdminDashboardSnapshot, AdminMemberView, AdminPenView, AdminShareView};

use super::app::{
    DoorController, DoorEvent, DoorFuture, check_tui_panicked, drain_door_events_at,
    handle_key_event_at, handle_mouse_event, handle_mouse_event_at, handle_paste_event,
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
        Ok(SlashCommand::ApproveList)
    );
    assert_eq!(
        parse_slash_command("/approve 123-456 --server"),
        Ok(SlashCommand::ApproveCode {
            verify_code: "123456".to_owned(),
            allow_server: true,
        })
    );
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
        parse_slash_command("/open --for 10m"),
        Ok(SlashCommand::Open {
            max_duration_secs: Some(600),
        })
    );
    assert_eq!(
        parse_slash_command("/open --no-timeout"),
        Ok(SlashCommand::Open {
            max_duration_secs: None,
        })
    );
    assert_eq!(parse_slash_command("/close"), Ok(SlashCommand::Close));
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

    // Active door banner with 6-digit SAS prompt
    populated.active_door = Some(ActiveDoorView {
        window_id_hex: "01".repeat(16),
        pen_slug: "homepen".to_owned(),
        door_code: "ABCD-EFGH".to_owned(),
        role_label: "owner".to_owned(),
        expires_label: "5m left".to_owned(),
        knocks_count: 1,
        max_knocks: 10,
        pending_sas: Some(PendingDoorKnockView {
            knock_id: "02".repeat(16),
            handle: "dave".to_owned(),
            device_name: "tablet".to_owned(),
            sas_code: "654-321".to_owned(),
            warning: Some("Confirm directly with dave.".to_owned()),
            is_owner_own_device: false,
        }),
    });
    populated.install_confirmation_at(
        PendingConfirmation::DoorKnock {
            knock_id: "02".repeat(16),
            pen_slug: "homepen".to_owned(),
            handle: "dave".to_owned(),
            device_name: "tablet".to_owned(),
            sas_code: "654-321".to_owned(),
            is_owner_own_device: false,
        },
        Instant::now(),
    );
    let term_door = render_to_terminal(100, 30, &populated, &theme);
    let door_text = buffer_text(&term_door);
    assert!(door_text.contains("ABCD-EFGH"));
    assert!(door_text.contains("654-321"));
    assert!(
        door_text.contains("door [last 3 SAS / n=cancel]>"),
        "missing last-3 SAS prompt label"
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
        _max_duration_secs: Option<u64>,
    ) -> DoorFuture<'a, anyhow::Result<ActiveDoorView>> {
        Box::pin(async { anyhow::bail!("unused") })
    }

    fn close<'a>(&'a mut self) -> DoorFuture<'a, anyhow::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn resolve_knock<'a>(
        &'a mut self,
        _knock_id: &'a str,
        _approved: bool,
    ) -> DoorFuture<'a, anyhow::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn poll_event(&mut self) -> Option<DoorEvent> {
        self.events.pop_front()
    }

    fn shutdown<'a>(&'a mut self) -> DoorFuture<'a, Option<anyhow::Result<()>>> {
        Box::pin(async { None })
    }
}

fn sample_knock(id: &str, sas: &str) -> PendingDoorKnockView {
    PendingDoorKnockView {
        knock_id: id.to_owned(),
        handle: "dave".to_owned(),
        device_name: "tablet".to_owned(),
        sas_code: sas.to_owned(),
        warning: Some("Verify SAS outside Hogman.".to_owned()),
        is_owner_own_device: false,
    }
}

fn sample_door_view(pending_sas: Option<PendingDoorKnockView>) -> ActiveDoorView {
    ActiveDoorView {
        window_id_hex: "01".repeat(16),
        pen_slug: "homepen".to_owned(),
        door_code: "ABCD-EFGH".to_owned(),
        role_label: "owner".to_owned(),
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

    // 1. Stale DoorKnock is cleared on Updated(None).
    let mut state = sample_populated_state();
    state.install_confirmation_at(
        PendingConfirmation::DoorKnock {
            knock_id: "aa".to_owned(),
            pen_slug: "homepen".to_owned(),
            handle: "dave".to_owned(),
            device_name: "tablet".to_owned(),
            sas_code: "957-115".to_owned(),
            is_owner_own_device: false,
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
async fn door_knock_enter_debounce_and_last_three_sas_digits() {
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
                pen_slug: "homepen".to_owned(),
                handle: "dave".to_owned(),
                device_name: "tablet".to_owned(),
                sas_code: "957-115".to_owned(),
                is_owner_own_device: false,
            },
            t0,
        );
        state
    };

    // 1. Enter within < 500ms is ignored and leaves prompt & input intact.
    let t0 = Instant::now();
    let mut state = make_state(t0);
    for ch in "115".chars() {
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
    assert_eq!(state.input, "115");

    // 2. After >= 500ms, matching last-3 SAS digits approves.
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
        CommandOutcome::ResolveDoorKnock {
            knock_id: "bb".to_owned(),
            approved: true,
        }
    );

    // 3. Plain "y", "yes", and wrong digits MUST NOT approve.
    let pending = PendingConfirmation::DoorKnock {
        knock_id: "bb".to_owned(),
        pen_slug: "homepen".to_owned(),
        handle: "dave".to_owned(),
        device_name: "tablet".to_owned(),
        sas_code: "957-115".to_owned(),
        is_owner_own_device: false,
    };
    for bad in ["y", "yes", "957", "116", "n", "no", ""] {
        assert_eq!(
            evaluate_confirmation(&pending, bad),
            ConfirmAction::DoorKnock {
                knock_id: "bb".to_owned(),
                approved: false,
            },
            "expected {bad:?} to NOT approve door knock"
        );
    }
    assert_eq!(
        evaluate_confirmation(&pending, "115"),
        ConfirmAction::DoorKnock {
            knock_id: "bb".to_owned(),
            approved: true,
        }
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
            pen_slug: "pen-a".to_owned(),
            handle: "alice".to_owned(),
            device_name: "laptop".to_owned(),
            sas_code: "957-115".to_owned(),
            is_owner_own_device: false,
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
            pen_slug: "pen-a".to_owned(),
            handle: "alice".to_owned(),
            device_name: "laptop".to_owned(),
            sas_code: "957-115".to_owned(),
            is_owner_own_device: false,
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
