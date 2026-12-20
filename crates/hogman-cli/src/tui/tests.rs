//! Unit and `TestBackend` rendering tests for `hogman vt100`.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::style::Color;

use hogman_dag::{Ed25519PublicKey, GroupId, InviteId};

use crate::admin_ui::{AdminDashboardSnapshot, AdminMemberView, AdminPenView, AdminShareView};
use crate::ops::{PreparedApproveInvite, SAS_VERIFY_CODE_WARNING};

use super::app::{
    DoorController, DoorEvent, DoorFuture, drain_door_events_at, handle_key_event_at,
    handle_paste_event,
};
use super::commands::{
    CommandContext, CommandOutcome, ConfirmAction, SlashCommand, evaluate_confirmation,
    log_pending_approval_list, parse_slash_command, tokenize_args,
};
use super::render::render;
use super::sanitize::{format_safe_error, sanitize_multiline, sanitize_single_line};
use super::state::{
    ActiveDoorView, CONFIRM_ENTER_DEBOUNCE, LogLevel, PendingConfirmation, PendingDoorKnockView,
    TuiSnapshot, TuiState,
};
use super::theme::Theme;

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
                subpens: Vec::new(),
                shares: vec![
                    AdminShareView {
                        share_slug: "photos".to_owned(),
                        subpen_slug: None,
                        fqdn: "photos--homepen.p.example.net".to_owned(),
                        display_name: "Family Photos".to_owned(),
                        cert_status: Some("ready".to_owned()),
                    },
                    AdminShareView {
                        share_slug: "wiki".to_owned(),
                        subpen_slug: Some("team".to_owned()),
                        fqdn: "wiki--team--homepen.p.example.net".to_owned(),
                        display_name: "Wiki".to_owned(),
                        cert_status: Some("minting".to_owned()),
                    },
                    AdminShareView {
                        share_slug: "mc".to_owned(),
                        subpen_slug: None,
                        fqdn: "mc--homepen.p.example.net".to_owned(),
                        display_name: "Minecraft".to_owned(),
                        cert_status: None,
                    },
                ],
                expiring_cert_grants: Vec::new(),
                auto_renew_audit: Vec::new(),
            }],
            applied_mutations: Vec::new(),
        },
        daemon_running: true,
        pending_approvals: vec![sample_prepared_approve(false)],
        ..TuiSnapshot::default()
    };
    let mut state = TuiState::new(Some("homepen".to_owned()), snapshot);
    state.push_log(LogLevel::Ok, "Synced 'homepen': seq=12.");
    state
}

fn sample_prepared_approve(requested_server: bool) -> PreparedApproveInvite {
    let pk = Ed25519PublicKey([0x11; 32]);
    PreparedApproveInvite {
        group_id: GroupId::from_bytes([0x22; 32]),
        pen_slug: "homepen".to_owned(),
        pen_apex: "p.example.net".to_owned(),
        invite_id: InviteId([0x33; 16]),
        invite_id_hex: hex::encode([0x33; 16]),
        submitter_device_pubkey: pk,
        submitter_fingerprint: "1111-1111-1111-1111".to_owned(),
        submitted_handle: "carol".to_owned(),
        handle: "carol".to_owned(),
        device_name: "phone".to_owned(),
        requested_server,
        approved_is_host: requested_server,
        pinned_handle: None,
        is_additional_device: false,
        is_device_add: false,
        is_door_vouched: false,
        requester_device_pubkey: None,
        requester_device_name: None,
        verify_code: 123_456,
        verify_code_formatted: "123-456".to_owned(),
        handle_collision: false,
        device_name_collision: false,
        active_handles: Default::default(),
        existing_handle_subpens: Vec::new(),
        unapprovable_reason: None,
    }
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
            "/share app 127.0.0.1:8080 --display-name \"My App\" --subpen team --allow-dir-listing"
        ),
        Ok(SlashCommand::SharePublish {
            slug: "app".to_owned(),
            target: "127.0.0.1:8080".to_owned(),
            display_name: Some("My App".to_owned()),
            subpen: Some("team".to_owned()),
            allow_dir_listing: true,
        })
    );
    assert_eq!(
        parse_slash_command("/unshare app --subpen team"),
        Ok(SlashCommand::Unshare {
            slug: "app".to_owned(),
            subpen: Some("team".to_owned()),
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
fn confirmation_gate_requires_exact_server_word() {
    let member_pending = PendingConfirmation::Approve {
        prepared: Box::new(sample_prepared_approve(false)),
        require_server_word: false,
    };
    assert_eq!(
        evaluate_confirmation(&member_pending, "y"),
        ConfirmAction::Approve { confirmed: true }
    );
    assert_eq!(
        evaluate_confirmation(&member_pending, "n"),
        ConfirmAction::Approve { confirmed: false }
    );

    let server_pending = PendingConfirmation::Approve {
        prepared: Box::new(sample_prepared_approve(true)),
        require_server_word: true,
    };
    assert_eq!(
        evaluate_confirmation(&server_pending, "y"),
        ConfirmAction::Approve { confirmed: false }
    );
    assert_eq!(
        evaluate_confirmation(&server_pending, "server"),
        ConfirmAction::Approve { confirmed: false }
    );
    assert_eq!(
        evaluate_confirmation(&server_pending, "SERVER"),
        ConfirmAction::Approve { confirmed: true }
    );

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

    // Populated pen 100x30
    let mut populated = sample_populated_state();
    let term_pop = render_to_terminal(100, 30, &populated, &theme);
    let pop_text = buffer_text(&term_pop);
    assert!(pop_text.contains("Home Pen"));
    assert!(pop_text.contains("alice"));
    assert!(pop_text.contains("[TLS]"));
    assert!(pop_text.contains("[MNT]"));
    assert!(pop_text.contains("Msgs: —"));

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
                subpens: Vec::new(),
                shares: vec![AdminShareView {
                    share_slug: "app".to_owned(),
                    subpen_slug: None,
                    fqdn: "app--homepen.p.example.net".to_owned(),
                    display_name: bomb.to_owned(),
                    cert_status: Some("ready".to_owned()),
                }],
                expiring_cert_grants: Vec::new(),
                auto_renew_audit: Vec::new(),
            }],
            applied_mutations: Vec::new(),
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
        subpens: Vec::new(),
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
        },
        pending_approvals_by_pen: pending_by_pen,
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

    // Footer hint mentions Tab/Alt+1-9.
    assert!(text.contains("Tab/Alt+1-9: pen"), "missing footer hint");

    // Non-panicking at 50x16 and 30x10.
    let _ = render_to_terminal(50, 16, &state, &theme);
    let _ = render_to_terminal(30, 10, &state, &theme);
}

#[test]
fn render_escapes_zero_width_char_in_device_name() {
    let mut state = sample_populated_state();
    state.snapshot.dashboard.pens[0].members[0].device_name = "laptop\u{200b}".to_owned();
    let term = render_to_terminal(100, 30, &state, &Theme::amber());
    let rendered = buffer_text(&term);
    assert!(
        rendered.contains("laptop\\u{200b}"),
        "expected escaped U+200B in rendered buffer, got: {rendered}"
    );
    assert!(!rendered.contains('\u{200b}'));
}

#[test]
fn approve_list_never_prints_verify_code_and_includes_warning() {
    let mut state = sample_populated_state();
    let mut pending = sample_prepared_approve(false);
    pending.verify_code = 957_115;
    pending.verify_code_formatted = "957-115".to_owned();
    log_pending_approval_list(&mut state, &[pending]);

    let joined: String = state
        .log_lines
        .iter()
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !joined.contains("957-115"),
        "formatted verify code leaked in /approve list:\n{joined}"
    );
    assert!(
        !joined.contains("957115"),
        "compact verify code leaked in /approve list:\n{joined}"
    );
    assert!(
        joined.contains(SAS_VERIFY_CODE_WARNING),
        "missing SAS_VERIFY_CODE_WARNING in /approve list:\n{joined}"
    );
    assert!(joined.contains("carol"));
    assert!(joined.contains("phone"));
    assert!(joined.contains("invite="));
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

    fn shutdown<'a>(&'a mut self) -> DoorFuture<'a, ()> {
        Box::pin(async {})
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
fn door_knock_queues_behind_approve_and_promotes_on_clear() {
    let t0 = Instant::now();
    let mut state = sample_populated_state();
    state.insert_char('y');
    state.install_confirmation_at(
        PendingConfirmation::Approve {
            prepared: Box::new(sample_prepared_approve(false)),
            require_server_word: false,
        },
        t0,
    );
    // Input cleared on install.
    assert!(state.input.is_empty());

    // Incoming knock while Approve is active MUST NOT overwrite Approve.
    state.insert_char('y');
    let mut door = QueueDoorController::default();
    door.events
        .push_back(DoorEvent::Updated(sample_door_view(Some(sample_knock(
            "aa", "957-115",
        )))));
    drain_door_events_at(&mut state, &mut door, t0 + Duration::from_millis(10));

    assert!(matches!(
        state.pending_confirm,
        Some(PendingConfirmation::Approve { .. })
    ));
    assert_eq!(state.queued_door_knocks.len(), 1);
    assert_eq!(state.input, "y");

    // Once Approve clears, queued knock installs automatically and clears input.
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
fn door_updated_none_clears_stale_knock_without_touching_approve_or_kick() {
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

    // 2. Active Approve is NOT cleared on Updated(None), but stale queued knock is pruned.
    let mut state = sample_populated_state();
    state.install_confirmation_at(
        PendingConfirmation::Approve {
            prepared: Box::new(sample_prepared_approve(false)),
            require_server_word: false,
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
        Some(PendingConfirmation::Approve { .. })
    ));
    assert!(state.queued_door_knocks.is_empty());

    // 3. Active Kick is NOT cleared on Updated(None).
    let mut state = sample_populated_state();
    state.install_confirmation_at(
        PendingConfirmation::Kick {
            pen_slug: "homepen".to_owned(),
            target_summary: "alice / laptop".to_owned(),
            device_pubkeys: vec![Ed25519PublicKey([0x44; 32])],
        },
        t0,
    );
    let mut door = QueueDoorController::default();
    door.events
        .push_back(DoorEvent::Updated(sample_door_view(None)));
    drain_door_events_at(&mut state, &mut door, t0 + Duration::from_millis(20));
    assert!(matches!(
        state.pending_confirm,
        Some(PendingConfirmation::Kick { .. })
    ));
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
        PendingConfirmation::Approve {
            prepared: Box::new(sample_prepared_approve(false)),
            require_server_word: false,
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
