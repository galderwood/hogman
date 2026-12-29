//! Inline modal renderers (with deterministic pre-wrapping and viewport-bounded cursor tracking)
//! and the full-width borderless `OpenDoorLive` band.

use std::time::Instant;

use hogman_dag::pobox::DoorKind;
use ratatui::Frame;
use ratatui::layout::{Alignment, Position, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Padding, Paragraph};

use super::super::pobox_door::format_remaining_ttl;
use super::super::sanitize::{escape_live_input_preserving_spaces, sanitize_single_line};
use super::super::state::{
    ActiveDoorView, ComposeField, ComposeMode, DoorTtlPreset, ModalInput, ModalState,
    NewShareField, SecretModalInput, TuiState, format_send_peer_label, format_transfer_bytes,
};
use super::super::theme::Theme;
use super::{
    DOOR_KEY_RECOMMENDED_COLS, RenderOutput, char_display_width, display_width, kv_hanging_indent,
    kv_line, truncate_to_width, wrap_line_to_width, wrap_line_with_hanging_indent,
};

struct ModalBody {
    inner: Rect,
    lines: Vec<Line<'static>>,
    cursor_pos: Option<Position>,
}

impl ModalBody {
    fn new(inner: Rect) -> Self {
        Self {
            inner,
            lines: Vec::new(),
            cursor_pos: None,
        }
    }

    fn push_wrapped(&mut self, line: Line<'static>) {
        let width = usize::from(self.inner.width).max(1);
        self.lines.extend(wrap_line_to_width(line, width));
    }

    fn push_wrapped_indent(&mut self, line: Line<'static>, hanging_indent: usize) {
        let width = usize::from(self.inner.width).max(1);
        self.lines
            .extend(wrap_line_with_hanging_indent(line, width, hanging_indent));
    }

    fn push_kv(
        &mut self,
        label: &'static str,
        value: impl Into<String>,
        value_style: Style,
        theme: &Theme,
    ) {
        self.push_wrapped_indent(
            kv_line(label, value, value_style, theme),
            kv_hanging_indent(label),
        );
    }

    fn push_blank(&mut self) {
        self.lines.push(Line::from(""));
    }

    fn push_error(&mut self, error: Option<&str>, theme: &Theme) {
        if let Some(err) = error {
            self.push_wrapped(Line::from(Span::styled(
                sanitize_single_line(err),
                theme.err_text(),
            )));
        }
    }

    fn push_esc_cancel_footer(&mut self, theme: &Theme) {
        self.push_blank();
        self.push_wrapped(Line::from(vec![
            Span::styled("[Enter]", theme.bar()),
            Span::styled(" Confirm   ", theme.base()),
            Span::styled("[Esc]", theme.dim()),
            Span::styled(" Cancel", theme.dim()),
        ]));
    }

    fn push_input(
        &mut self,
        prompt: &str,
        input: &ModalInput,
        prompt_style: Style,
        theme: &Theme,
        active: bool,
    ) {
        let line_y = self
            .inner
            .y
            .saturating_add(u16::try_from(self.lines.len()).unwrap_or(u16::MAX));
        let (input_line, pos) = render_modal_input_line(
            prompt,
            input,
            self.inner.x,
            line_y,
            self.inner.width,
            self.inner.bottom(),
            prompt_style,
            theme,
            active,
        );
        self.lines.push(input_line);
        if pos.is_some() {
            self.cursor_pos = pos;
        }
    }

    /// Renders a fixed-width, non-length-leaking [`SecretModalInput`] row without ever echoing
    /// cleartext or setting cursor column from password length.
    fn push_secret_input(
        &mut self,
        prompt: &str,
        input: &SecretModalInput,
        prompt_style: Style,
        theme: &Theme,
    ) {
        const PULSE_FRAMES: [&str; 3] = ["[•  ]", "[ • ]", "[  •]"];

        let max_cols = usize::from(self.inner.width);
        if max_cols == 0 {
            self.lines.push(Line::from(""));
            self.cursor_pos = None;
            return;
        }

        let line_y = self
            .inner
            .y
            .saturating_add(u16::try_from(self.lines.len()).unwrap_or(u16::MAX));
        let prompt_fit = if display_width(prompt) >= max_cols {
            truncate_to_width(prompt, max_cols.saturating_sub(1))
        } else {
            prompt.to_owned()
        };
        let prompt_w = display_width(&prompt_fit);
        let avail = max_cols.saturating_sub(prompt_w);

        let indicator = if input.is_empty() {
            ""
        } else {
            PULSE_FRAMES[usize::from(input.activity_tick()) % PULSE_FRAMES.len()]
        };
        let visible = truncate_to_width(indicator, avail);
        let vis_w = display_width(&visible);
        let pad_w = avail.saturating_sub(vis_w);
        let input_style = theme.input_active();

        let mut spans = vec![
            Span::styled(prompt_fit, prompt_style),
            Span::styled(visible, input_style),
        ];
        if pad_w > 0 && theme.has_surface_bg() {
            spans.push(Span::styled(" ".repeat(pad_w), input_style));
        }
        self.lines.push(Line::from(spans));
        // When empty, place cursor at fixed `prompt_w`; once non-empty, hide cursor (`None`)
        // so terminal cursor column can NEVER reveal password length.
        self.cursor_pos = if input.is_empty() && line_y < self.inner.bottom() {
            let max_x = self
                .inner
                .x
                .saturating_add(self.inner.width.saturating_sub(1));
            let cx = self
                .inner
                .x
                .saturating_add(u16::try_from(prompt_w).unwrap_or(u16::MAX))
                .min(max_x);
            Some(Position::new(cx, line_y))
        } else {
            None
        };
    }
}

pub(super) fn render_modal(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &TuiState,
    modal: &ModalState,
    theme: &Theme,
    now: Instant,
    out: &mut RenderOutput,
) {
    if area.width < 12 || area.height < 5 {
        return;
    }

    if let ModalState::OpenDoorLive { pen_slug } = modal {
        render_open_door_live_band(frame, area, state, pen_slug, theme, out);
        return;
    }

    let (title, border_style, desired_w, desired_h): (String, Style, u16, u16) = match modal {
        ModalState::OpenDoorConfig { pen_slug, .. } => (
            format!(" Open PO Box Door · {} ", sanitize_single_line(pen_slug)),
            theme.border_focus(),
            72,
            13,
        ),
        ModalState::OpenDoorAlreadyExists { pen_slug, .. } => (
            format!(" Door Already Open · {} ", sanitize_single_line(pen_slug)),
            theme.warn(),
            66,
            11,
        ),
        ModalState::OpenDoorLive { .. } => unreachable!(),
        ModalState::ApproveKnock {
            pen_slug,
            door_kind,
            pending_restore_member_id,
            ..
        } => {
            let kind = match door_kind {
                DoorKind::JoinPen => "JoinPen",
                DoorKind::AddOwnDevice => "AddOwnDevice",
            };
            let h = if pending_restore_member_id.is_some() {
                23
            } else {
                18
            };
            (
                format!(" Approve {kind} · {} ", sanitize_single_line(pen_slug)),
                if pending_restore_member_id.is_some() {
                    theme.err()
                } else {
                    theme.warn()
                },
                76,
                h,
            )
        }
        ModalState::ApproveEscalation {
            required_token,
            restore_member_id,
            handle,
            ..
        } => {
            if restore_member_id.is_some() {
                (
                    format!(" IDENTITY RESTORE · @{} ", sanitize_single_line(handle)),
                    theme.err(),
                    76,
                    16,
                )
            } else {
                (
                    format!(" SECURITY ESCALATION · {required_token} "),
                    theme.err(),
                    72,
                    14,
                )
            }
        }
        ModalState::ApproveOwnerDeviceAdd { pen_slug, .. } => (
            format!(
                " Approve Owner Device-Add · {} ",
                sanitize_single_line(pen_slug)
            ),
            theme.warn(),
            72,
            14,
        ),
        ModalState::ApproveBackfill {
            pen_slug,
            pending_restore_member_id,
            ..
        } => (
            format!(
                " Approve Directory Backfill · {} ",
                sanitize_single_line(pen_slug)
            ),
            if pending_restore_member_id.is_some() {
                theme.err()
            } else {
                theme.warn()
            },
            76,
            if pending_restore_member_id.is_some() {
                19
            } else {
                15
            },
        ),
        ModalState::ApproveOwnDeviceBackfill { pen_slug, .. } => (
            format!(
                " Verify Own-Device Backfill · {} ",
                sanitize_single_line(pen_slug)
            ),
            theme.warn(),
            72,
            19,
        ),
        ModalState::KickDevice { pen_slug, .. } => (
            format!(
                " Kick (Revoke) Device · {} ",
                sanitize_single_line(pen_slug)
            ),
            theme.err(),
            72,
            15,
        ),
        ModalState::KickMember {
            pen_slug, devices, ..
        } => {
            let visible_rows = u16::try_from(devices.len().min(6)).unwrap_or(6);
            let extra_overflow = if devices.len() > 6 { 1 } else { 0 };
            (
                format!(
                    " Kick (Revoke) Member · {} ",
                    sanitize_single_line(pen_slug)
                ),
                theme.err(),
                74,
                (14 + visible_rows + extra_overflow).min(23),
            )
        }
        ModalState::NewShare { pen_slug, .. } => (
            format!(" New Local Share · {} ", sanitize_single_line(pen_slug)),
            theme.border_focus(),
            74,
            16,
        ),
        ModalState::RemoveShare { pen_slug, .. } => (
            format!(" Remove Local Share · {} ", sanitize_single_line(pen_slug)),
            theme.err(),
            70,
            12,
        ),
        ModalState::ComposeMessage { pen_slug, .. } => (
            format!(
                " Compose PO Box Message · {} ",
                sanitize_single_line(pen_slug)
            ),
            theme.border_focus(),
            74,
            15,
        ),
        ModalState::UnlockOwnerVault { pen_slug, .. } => (
            format!(" Unlock Owner Vault · {} ", sanitize_single_line(pen_slug)),
            theme.warn(),
            70,
            13,
        ),
        ModalState::AcceptIncomingSend { pen_slug, .. } => (
            format!(" Incoming P2P Send · {} ", sanitize_single_line(pen_slug)),
            theme.warn(),
            78,
            17,
        ),
        ModalState::Help => (
            " hogman vt100 · Keybindings (lazygit layout) ".to_owned(),
            theme.border_focus(),
            76,
            22,
        ),
    };

    let popup = centered_rect(area, desired_w, desired_h);
    out.modal_rect = Some(popup);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Thick)
        .border_style(border_style)
        .padding(Padding::horizontal(1))
        .title(Span::styled(title, border_style))
        .style(theme.base());
    let inner = block.inner(popup);
    frame.render_widget(block, popup);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let debouncing = state.is_confirm_debounced(now);
    let mut body = ModalBody::new(inner);

    match modal {
        ModalState::OpenDoorConfig {
            local_is_owner,
            door_kind,
            ttl_preset,
            error,
            ..
        } => {
            if *local_is_owner {
                let is_friend = *door_kind == DoorKind::JoinPen;
                let kind_spans = vec![
                    Span::styled(format!("{:<14}", "Door for:"), theme.dim()),
                    Span::styled(
                        " [ Friend ] ",
                        if is_friend { theme.bar() } else { theme.dim() },
                    ),
                    Span::styled(
                        " [ Own Device ] ",
                        if !is_friend { theme.bar() } else { theme.dim() },
                    ),
                    Span::styled(" (↑/↓ or Tab)", theme.dim()),
                ];
                body.push_wrapped(Line::from(kind_spans));
                let kind_desc = match door_kind {
                    DoorKind::JoinPen => "JoinPen (owner — streams knocks until closed)",
                    DoorKind::AddOwnDevice => "AddOwnDevice (own device — single-use)",
                };
                body.push_kv("Mode:", kind_desc, theme.bright(), theme);
            } else {
                body.push_kv(
                    "Kind:",
                    "AddOwnDevice (member — single-use)",
                    theme.bright(),
                    theme,
                );
            }
            let mut ttl_spans = vec![Span::styled(format!("{:<14}", "Duration:"), theme.dim())];
            for preset in DoorTtlPreset::ALL {
                let active = *ttl_preset == preset;
                ttl_spans.push(Span::styled(
                    format!(" [ {} ] ", preset.label()),
                    if active { theme.bar() } else { theme.dim() },
                ));
            }
            ttl_spans.push(Span::styled(" (←/→)", theme.dim()));
            body.push_wrapped(Line::from(ttl_spans));

            body.push_blank();
            body.push_wrapped(Line::from(Span::styled(
                "Press c anytime to close door & wipe all pending knocks.",
                theme.dim(),
            )));
            body.push_error(error.as_deref(), theme);
            body.push_blank();
            body.push_wrapped(Line::from(vec![
                Span::styled("[Enter]", theme.bar()),
                Span::styled(" Open Door   ", theme.base()),
                Span::styled("[Esc]", theme.dim()),
                Span::styled(" Cancel", theme.dim()),
            ]));
        }
        ModalState::OpenDoorAlreadyExists {
            pen_slug,
            door_id_hex,
            expires_at_unix,
        } => {
            let short_id: String = sanitize_single_line(door_id_hex).chars().take(12).collect();
            let rem = format_remaining_ttl(*expires_at_unix, crate::ops::unix_now_secs());
            body.push_wrapped(Line::from(vec![
                Span::styled("DOOR OPEN: ", theme.warn()),
                Span::styled(
                    format!(
                        "Door ({short_id}…) is already open on '{}' ({rem}), but its local door key secret is unavailable on this device.",
                        sanitize_single_line(pen_slug)
                    ),
                    theme.base(),
                ),
            ]));
            body.push_blank();
            body.push_wrapped(Line::from(Span::styled(
                "Single-door policy allows one open door per pen per device. Close it to open a fresh door.",
                theme.dim(),
            )));
            body.push_blank();
            body.push_wrapped(Line::from(vec![
                Span::styled("[c]", theme.warn()),
                Span::styled(" Close existing door & open new   ", theme.base()),
                Span::styled("[Esc]", theme.dim()),
                Span::styled(" Keep open", theme.dim()),
            ]));
        }
        ModalState::OpenDoorLive { .. } => unreachable!(),
        ModalState::ApproveKnock {
            door_kind,
            handle,
            device_name,
            fingerprint,
            wants_host,
            client_only,
            sas_code,
            is_owner_handle_collision,
            pending_restore_member_id,
            input,
            error,
            ..
        } => {
            // Prominent double-framed `VERIFY CODE: X X X - X X X` box.
            let spaced_sas = format_spaced_sas(sas_code);
            let banner_body = format!("  VERIFY CODE:  {spaced_sas}  ");
            let box_inner_w =
                display_width(&banner_body).min(usize::from(inner.width).saturating_sub(2));
            let top_rule = format!("╔{}╗", "═".repeat(box_inner_w));
            let mid_text = format!("║{}║", truncate_to_width(&banner_body, box_inner_w));
            let bot_rule = format!("╚{}╝", "═".repeat(box_inner_w));
            body.push_wrapped(
                Line::from(Span::styled(top_rule, theme.warn())).alignment(Alignment::Center),
            );
            body.push_wrapped(
                Line::from(Span::styled(mid_text, theme.banner())).alignment(Alignment::Center),
            );
            body.push_wrapped(
                Line::from(Span::styled(bot_rule, theme.warn())).alignment(Alignment::Center),
            );
            body.push_wrapped(
                Line::from(Span::styled(
                    "Compare with joining device — approve ONLY if identical",
                    theme.base(),
                ))
                .alignment(Alignment::Center),
            );
            if let Some(mid_hex) = pending_restore_member_id.as_deref() {
                let h = sanitize_single_line(handle);
                let safe_mid = sanitize_single_line(mid_hex);
                body.push_blank();
                body.push_wrapped(Line::from(vec![
                    Span::styled("WARNING: ", theme.err()),
                    Span::styled(
                        format!(
                            "RESTORES @{h}'s original identity (member_id {safe_mid}) — they will inherit all app accounts keyed to @{h} (Step 2 requires typing '{h}')."
                        ),
                        theme.err_text(),
                    ),
                ]));
            }
            body.push_blank();
            body.push_kv(
                "Handle:",
                format!("@{}", sanitize_single_line(handle)),
                theme.bright(),
                theme,
            );
            body.push_kv(
                "Device:",
                sanitize_single_line(device_name),
                theme.base(),
                theme,
            );
            let (role_str, role_style) = if *is_owner_handle_collision {
                (
                    "[!OWN] OWNER-HANDLE collision (host forced OFF; Step 2 OWNER-HANDLE)",
                    theme.err_text(),
                )
            } else if *client_only {
                (
                    "client-only (--client-only; Tab to enable hosting)",
                    theme.base(),
                )
            } else if *wants_host || *door_kind == DoorKind::AddOwnDevice {
                (
                    "desktop (hosting enabled; Tab for client-only)",
                    theme.bright(),
                )
            } else {
                ("client-only", theme.base())
            };
            body.push_kv("Role:", role_str, role_style, theme);
            body.push_kv(
                "Key ID:",
                sanitize_single_line(fingerprint),
                theme.bright(),
                theme,
            );
            body.push_blank();

            let prompt = if *door_kind == DoorKind::AddOwnDevice {
                if debouncing {
                    "Wait 500ms... Type 6-digit verify code: "
                } else {
                    "Type 6-digit verify code + Enter (or n to decline): "
                }
            } else if debouncing {
                "Wait 500ms... [y/N]: "
            } else {
                "Does code match? [y/N]: "
            };
            body.push_input(
                prompt,
                input,
                if debouncing {
                    theme.dim()
                } else {
                    theme.bright()
                },
                theme,
                true,
            );
            body.push_error(error.as_deref(), theme);
            body.push_esc_cancel_footer(theme);
        }
        ModalState::ApproveEscalation {
            pen_slug,
            handle,
            device_name,
            fingerprint,
            required_token,
            restore_member_id,
            input,
            error,
            ..
        } => {
            let h = sanitize_single_line(handle);
            let d = sanitize_single_line(device_name);
            let p = sanitize_single_line(pen_slug);
            if let Some(mid_hex) = restore_member_id.as_deref() {
                let safe_mid = sanitize_single_line(mid_hex);
                body.push_wrapped(Line::from(vec![
                    Span::styled("WARNING: ", theme.err()),
                    Span::styled(
                        format!(
                            "RESTORES @{h}'s original identity (member_id {safe_mid}) — they will inherit all app accounts keyed to @{h}."
                        ),
                        theme.err_text(),
                    ),
                ]));
                body.push_wrapped(Line::from(Span::styled(
                    format!("Device '{d}' on '{p}' will be bound to @{h}'s original member_id."),
                    theme.base(),
                )));
            } else if required_token == "SERVER" {
                body.push_wrapped(Line::from(vec![
                    Span::styled("WARNING: ", theme.err()),
                    Span::styled(
                        format!("@{h} / {d} requested [HOST] hosting access on '{p}'."),
                        theme.err_text(),
                    ),
                ]));
                body.push_wrapped(Line::from(Span::styled(
                    "Servers can publish shares and receive an auto-renewing 90-day host CertGrant.",
                    theme.base(),
                )));
            } else {
                body.push_wrapped(Line::from(vec![
                    Span::styled("WARNING: ", theme.err()),
                    Span::styled(
                        format!(
                            "Join request for @{h} / {d} uses the owner's handle on '{p}'; host role forced OFF."
                        ),
                        theme.err_text(),
                    ),
                ]));
            }
            body.push_blank();
            body.push_kv(
                "Key ID:",
                sanitize_single_line(fingerprint),
                theme.bright(),
                theme,
            );
            body.push_blank();

            let prompt = if debouncing {
                format!("Wait 500ms... Type {required_token}: ")
            } else {
                format!("Type exact {required_token} + Enter: ")
            };
            body.push_input(
                &prompt,
                input,
                if debouncing { theme.dim() } else { theme.err() },
                theme,
                true,
            );
            body.push_error(error.as_deref(), theme);
            body.push_esc_cancel_footer(theme);
        }
        ModalState::ApproveOwnerDeviceAdd {
            authoritative_handle,
            requester_device_name,
            new_device_name,
            fingerprint,
            client_only,
            input,
            error,
            ..
        } => {
            // NO SAS displayed for OwnerDeviceAdd (already verified by member's existing device).
            body.push_kv(
                "Handle:",
                format!(
                    "@{} (authoritative directory handle)",
                    sanitize_single_line(authoritative_handle)
                ),
                theme.bright(),
                theme,
            );
            body.push_kv(
                "Via Device:",
                format!(
                    "{} (SAS already verified by member)",
                    sanitize_single_line(requester_device_name)
                ),
                theme.base(),
                theme,
            );
            body.push_kv(
                "New Device:",
                format!(
                    "{} ({})",
                    sanitize_single_line(new_device_name),
                    if *client_only {
                        "client-only; Tab to enable hosting"
                    } else {
                        "desktop hosting enabled; Tab for client-only"
                    }
                ),
                theme.base(),
                theme,
            );
            body.push_kv(
                "Key ID:",
                sanitize_single_line(fingerprint),
                theme.bright(),
                theme,
            );
            body.push_blank();
            let prompt = if debouncing {
                "Wait 500ms... [y/N]: "
            } else {
                "Approve this device? [y/N]: "
            };
            body.push_input(
                prompt,
                input,
                if debouncing {
                    theme.dim()
                } else {
                    theme.bright()
                },
                theme,
                true,
            );
            body.push_error(error.as_deref(), theme);
            body.push_esc_cancel_footer(theme);
        }
        ModalState::ApproveBackfill {
            handle,
            device_name,
            fingerprint,
            is_owner_handle_collision,
            pending_restore_member_id,
            input,
            error,
            ..
        } => {
            body.push_wrapped(Line::from(Span::styled(
                "Device is already active in Layer-0 but missing its encrypted directory entry.",
                theme.base(),
            )));
            body.push_blank();
            body.push_kv(
                "Handle:",
                format!("@{}", sanitize_single_line(handle)),
                theme.bright(),
                theme,
            );
            body.push_kv(
                "Device:",
                sanitize_single_line(device_name),
                theme.base(),
                theme,
            );
            body.push_kv(
                "Key ID:",
                sanitize_single_line(fingerprint),
                theme.bright(),
                theme,
            );
            if let Some(mid_hex) = pending_restore_member_id.as_deref() {
                let h = sanitize_single_line(handle);
                let safe_mid = sanitize_single_line(mid_hex);
                body.push_blank();
                body.push_wrapped(Line::from(vec![
                    Span::styled("WARNING: ", theme.err()),
                    Span::styled(
                        format!(
                            "RESTORES @{h}'s original identity (member_id {safe_mid}) — they will inherit all app accounts keyed to @{h}."
                        ),
                        theme.err_text(),
                    ),
                ]));
            } else if *is_owner_handle_collision {
                body.push_blank();
                body.push_wrapped(Line::from(vec![
                    Span::styled("WARNING: ", theme.err()),
                    Span::styled(
                        "Uses owner's handle — host role forced OFF.",
                        theme.err_text(),
                    ),
                ]));
            }
            body.push_blank();
            let required_restore_handle = pending_restore_member_id.as_ref().map(|_| {
                hogman_dag::normalize_member_handle_for_write(handle)
                    .unwrap_or_else(|_| handle.clone())
            });
            let prompt = if debouncing {
                "Wait 500ms... ".to_owned()
            } else if let Some(ref req_h) = required_restore_handle {
                format!("Type exact {} + Enter: ", sanitize_single_line(req_h))
            } else if *is_owner_handle_collision {
                "Type exact OWNER-HANDLE + Enter: ".to_owned()
            } else {
                "Backfill directory entry? [y/N]: ".to_owned()
            };
            body.push_input(
                &prompt,
                input,
                if debouncing {
                    theme.dim()
                } else if *is_owner_handle_collision || pending_restore_member_id.is_some() {
                    theme.err()
                } else {
                    theme.bright()
                },
                theme,
                true,
            );
            body.push_error(error.as_deref(), theme);
            body.push_esc_cancel_footer(theme);
        }
        ModalState::ApproveOwnDeviceBackfill {
            handle,
            device_name,
            fingerprint,
            sas_code,
            input,
            error,
            ..
        } => {
            // Prominent double-framed `VERIFY CODE: X X X - X X X` box (identical to ApproveKnock).
            let spaced_sas = format_spaced_sas(sas_code);
            let banner_body = format!("  VERIFY CODE:  {spaced_sas}  ");
            let box_inner_w =
                display_width(&banner_body).min(usize::from(inner.width).saturating_sub(2));
            let top_rule = format!("╔{}╗", "═".repeat(box_inner_w));
            let mid_text = format!("║{}║", truncate_to_width(&banner_body, box_inner_w));
            let bot_rule = format!("╚{}╝", "═".repeat(box_inner_w));
            body.push_wrapped(
                Line::from(Span::styled(top_rule, theme.warn())).alignment(Alignment::Center),
            );
            body.push_wrapped(
                Line::from(Span::styled(mid_text, theme.banner())).alignment(Alignment::Center),
            );
            body.push_wrapped(
                Line::from(Span::styled(bot_rule, theme.warn())).alignment(Alignment::Center),
            );
            body.push_wrapped(
                Line::from(Span::styled(
                    "Device is already active in Layer-0 but missing its owner directory entry",
                    theme.base(),
                ))
                .alignment(Alignment::Center),
            );
            body.push_blank();
            body.push_kv(
                "Handle:",
                format!("@{}", sanitize_single_line(handle)),
                theme.bright(),
                theme,
            );
            body.push_kv(
                "Device:",
                sanitize_single_line(device_name),
                theme.base(),
                theme,
            );
            body.push_kv(
                "Key ID:",
                sanitize_single_line(fingerprint),
                theme.bright(),
                theme,
            );
            body.push_blank();
            let prompt = if debouncing {
                "Wait 500ms... Type 6-digit verify code: "
            } else {
                "Type 6-digit verify code + Enter (or n to skip): "
            };
            body.push_input(
                prompt,
                input,
                if debouncing {
                    theme.dim()
                } else {
                    theme.bright()
                },
                theme,
                true,
            );
            body.push_error(error.as_deref(), theme);
            body.push_esc_cancel_footer(theme);
        }
        ModalState::KickDevice {
            handle,
            device_name,
            fingerprint,
            is_host,
            is_owner_handle,
            require_exact_kick,
            input,
            error,
            ..
        } => {
            let host_tag = if *is_host { " [HOST]" } else { "" };
            let own_tag = if *is_owner_handle {
                " [OWNER-HANDLE]"
            } else {
                ""
            };
            body.push_kv(
                "Target:",
                format!(
                    "@{} / {}{host_tag}{own_tag}",
                    sanitize_single_line(handle),
                    sanitize_single_line(device_name)
                ),
                theme.bright(),
                theme,
            );
            body.push_kv(
                "Key ID:",
                sanitize_single_line(fingerprint),
                theme.base(),
                theme,
            );
            body.push_blank();
            let extra = if *is_host {
                " Hosted shares on this server will stop serving."
            } else {
                ""
            };
            body.push_wrapped(Line::from(vec![
                Span::styled("WARNING: ", theme.err()),
                Span::styled(
                    format!(
                        "Appends irreversible Layer-0 RevokeDevice & rotates GMK immediately.{extra}"
                    ),
                    theme.err_text(),
                ),
            ]));
            body.push_blank();
            let prompt = if debouncing {
                "Wait 500ms... "
            } else if *require_exact_kick {
                "Type exact KICK + Enter: "
            } else {
                "Type y or KICK + Enter: "
            };
            body.push_input(
                prompt,
                input,
                if debouncing { theme.dim() } else { theme.err() },
                theme,
                true,
            );
            body.push_error(error.as_deref(), theme);
            body.push_esc_cancel_footer(theme);
        }
        ModalState::KickMember {
            handle,
            devices,
            require_exact_kick,
            input,
            error,
            ..
        } => {
            let count = devices.len();
            let noun = if count == 1 { "device" } else { "devices" };
            let host_tag = if *require_exact_kick { " [HOST]" } else { "" };
            body.push_kv(
                "Target:",
                format!(
                    "@{} ({count} active {noun}){host_tag}",
                    sanitize_single_line(handle)
                ),
                theme.bright(),
                theme,
            );
            const MAX_DISPLAYED_DEVICES: usize = 6;
            for dev in devices.iter().take(MAX_DISPLAYED_DEVICES) {
                let tag = if dev.is_host { " [HOST]" } else { "" };
                let fp = sanitize_single_line(&dev.fingerprint);
                body.push_wrapped(Line::from(vec![
                    Span::styled("  - ", theme.dim()),
                    Span::styled(sanitize_single_line(&dev.device_name), theme.bright()),
                    Span::styled(format!(" [{fp}]"), theme.dim()),
                    Span::styled(
                        tag,
                        if dev.is_host {
                            theme.err_text()
                        } else {
                            theme.base()
                        },
                    ),
                ]));
            }
            if devices.len() > MAX_DISPLAYED_DEVICES {
                body.push_wrapped(Line::from(Span::styled(
                    format!(
                        "  ... and {} more device(s)",
                        devices.len() - MAX_DISPLAYED_DEVICES
                    ),
                    theme.dim(),
                )));
            }
            body.push_blank();
            let extra = if *require_exact_kick {
                " Hosted shares on [HOST] devices will stop serving."
            } else {
                ""
            };
            body.push_wrapped(Line::from(vec![
                Span::styled("WARNING: ", theme.err()),
                Span::styled(
                    format!(
                        "Atomically revokes all {count} {noun} in one Layer-0 op & rotates GMK immediately.{extra}"
                    ),
                    theme.err_text(),
                ),
            ]));
            body.push_blank();
            let prompt = if debouncing {
                "Wait 500ms... "
            } else if *require_exact_kick {
                "Type exact KICK + Enter: "
            } else {
                "Type y or KICK + Enter: "
            };
            body.push_input(
                prompt,
                input,
                if debouncing { theme.dim() } else { theme.err() },
                theme,
                true,
            );
            body.push_error(error.as_deref(), theme);
            body.push_esc_cancel_footer(theme);
        }
        ModalState::NewShare {
            pen_slug,
            pen_apex,
            active_field,
            slug,
            target,
            display_name,
            error,
        } => {
            let slug_preview = {
                let s = slug.text.trim().to_ascii_lowercase();
                if s.is_empty() {
                    "<slug>".to_owned()
                } else {
                    sanitize_single_line(&s)
                }
            };
            let fqdn_preview = format!(
                "https://{slug_preview}--{}.{}",
                sanitize_single_line(pen_slug),
                sanitize_single_line(pen_apex)
            );

            body.push_input(
                "Slug:          ",
                slug,
                if *active_field == NewShareField::Slug {
                    theme.bright()
                } else {
                    theme.dim()
                },
                theme,
                *active_field == NewShareField::Slug,
            );
            body.push_kv("Preview:", fqdn_preview, theme.ok(), theme);
            body.push_blank();
            body.push_input(
                "Target:        ",
                target,
                if *active_field == NewShareField::Target {
                    theme.bright()
                } else {
                    theme.dim()
                },
                theme,
                *active_field == NewShareField::Target,
            );
            body.push_input(
                "Display Name:  ",
                display_name,
                if *active_field == NewShareField::DisplayName {
                    theme.bright()
                } else {
                    theme.dim()
                },
                theme,
                *active_field == NewShareField::DisplayName,
            );
            body.push_blank();
            body.push_wrapped(Line::from(Span::styled(
                "Target: http://127.0.0.1:PORT or /local/dir (game/folder flags on CLI `hogman share`).",
                theme.dim(),
            )));
            body.push_error(error.as_deref(), theme);
            body.push_blank();
            body.push_wrapped(Line::from(vec![
                Span::styled("[Tab]", theme.bright()),
                Span::styled(" Next field   ", theme.dim()),
                Span::styled("[Enter]", theme.bar()),
                Span::styled(" Publish   ", theme.base()),
                Span::styled("[Esc]", theme.dim()),
                Span::styled(" Cancel", theme.dim()),
            ]));
        }
        ModalState::RemoveShare {
            share_slug,
            fqdn,
            input,
            error,
            ..
        } => {
            body.push_wrapped(Line::from(vec![
                Span::styled("Unpublish ", theme.base()),
                Span::styled(sanitize_single_line(share_slug), theme.bright()),
                Span::styled(
                    format!(
                        " ({}) from this host immediately?",
                        sanitize_single_line(fqdn)
                    ),
                    theme.base(),
                ),
            ]));
            body.push_blank();
            let prompt = if debouncing {
                "Wait 500ms... "
            } else {
                "Type y + Enter to remove: "
            };
            body.push_input(
                prompt,
                input,
                if debouncing { theme.dim() } else { theme.err() },
                theme,
                true,
            );
            body.push_error(error.as_deref(), theme);
            body.push_esc_cancel_footer(theme);
        }
        ModalState::ComposeMessage {
            pen_slug,
            is_owner,
            mode,
            active_field,
            recipient,
            body: msg_body,
            pinned,
            error,
        } => {
            let safe_pen = sanitize_single_line(pen_slug);
            body.push_wrapped(Line::from(vec![
                Span::styled(
                    " [ Direct (@handle) ] ",
                    if *mode == ComposeMode::Direct {
                        theme.bar()
                    } else {
                        theme.dim()
                    },
                ),
                Span::styled(" ", theme.base()),
                Span::styled(
                    format!(" [ #{safe_pen} Shout ] "),
                    if *mode == ComposeMode::Shout {
                        theme.bar()
                    } else {
                        theme.dim()
                    },
                ),
                Span::styled("  (Ctrl-T)", theme.dim()),
            ]));
            body.push_blank();

            match mode {
                ComposeMode::Direct => {
                    body.push_input(
                        "To (@handle): ",
                        recipient,
                        if *active_field == ComposeField::Recipient {
                            theme.bright()
                        } else {
                            theme.dim()
                        },
                        theme,
                        *active_field == ComposeField::Recipient,
                    );
                }
                ComposeMode::Shout => {
                    if *is_owner {
                        let mark = if *pinned { "x" } else { " " };
                        body.push_wrapped(Line::from(Span::styled(
                            format!("[{mark}] Pin announcement (--pin)  (Ctrl-P)"),
                            if *pinned { theme.warn() } else { theme.dim() },
                        )));
                    } else {
                        body.push_wrapped(Line::from(Span::styled(
                            format!("To: #{safe_pen} (all pen members)"),
                            theme.dim(),
                        )));
                    }
                }
            }

            body.push_blank();
            body.push_wrapped(Line::from(Span::styled("Message:", theme.dim())));
            let body_active = *mode == ComposeMode::Shout || *active_field == ComposeField::Body;
            body.push_input(
                "> ",
                msg_body,
                if body_active {
                    theme.bright()
                } else {
                    theme.dim()
                },
                theme,
                body_active,
            );
            body.push_error(error.as_deref(), theme);
            body.push_blank();
            body.push_wrapped(Line::from(vec![
                Span::styled("[Enter]", theme.bar()),
                Span::styled(" Send   ", theme.base()),
                Span::styled("[Ctrl-T]", theme.dim()),
                Span::styled(" Mode   ", theme.dim()),
                Span::styled("[Esc]", theme.dim()),
                Span::styled(" Cancel", theme.dim()),
            ]));
        }
        ModalState::UnlockOwnerVault {
            pen_slug,
            input,
            error,
            has_pending_action,
            ..
        } => {
            let safe_pen = sanitize_single_line(pen_slug);
            body.push_wrapped(Line::from(Span::styled(
                format!("Enter local owner password for pen '{safe_pen}'."),
                theme.base(),
            )));
            body.push_wrapped(Line::from(Span::styled(
                "Auto-locks after 5m idle, system sleep, 30m max, L, or exit.",
                theme.dim(),
            )));
            if *has_pending_action {
                body.push_wrapped(Line::from(Span::styled(
                    "Your pending owner action will resume automatically after unlock.",
                    theme.dim(),
                )));
            }
            body.push_blank();
            body.push_secret_input("Owner password: ", input, theme.bright(), theme);
            body.push_error(error.as_deref(), theme);
            body.push_blank();
            body.push_wrapped(Line::from(vec![
                Span::styled("[Enter]", theme.bar()),
                Span::styled(" Unlock   ", theme.base()),
                Span::styled("[Esc]", theme.dim()),
                Span::styled(" Cancel", theme.dim()),
            ]));
        }
        ModalState::AcceptIncomingSend {
            short_id,
            sender_handle,
            sender_device,
            sender_fingerprint,
            root_name,
            kind,
            file_count,
            total_bytes,
            dest_preview,
            dest_dir,
            dest_error,
            expires_at_unix,
            error,
            ..
        } => {
            let sender_label = format!(
                "{} [{}]",
                format_send_peer_label(sender_handle, sender_device),
                sanitize_single_line(sender_fingerprint),
            );
            let safe_root = sanitize_single_line(root_name);
            let rem = format_remaining_ttl(*expires_at_unix, crate::ops::unix_now_secs());
            let kind_summary = if kind == "folder" {
                format!(
                    "Folder ({file_count} file(s), {}, {rem})",
                    format_transfer_bytes(*total_bytes),
                )
            } else {
                format!("File ({}, {rem})", format_transfer_bytes(*total_bytes))
            };
            body.push_kv("From:", sender_label, theme.bright(), theme);
            body.push_kv("Item:", safe_root, theme.bright(), theme);
            body.push_kv("Kind:", kind_summary, theme.base(), theme);
            body.push_kv(
                "Save to:",
                sanitize_single_line(dest_preview),
                if dest_error.is_none() {
                    theme.ok()
                } else {
                    theme.err_text()
                },
                theme,
            );
            if let Some(derr) = dest_error {
                body.push_wrapped(Line::from(Span::styled(
                    sanitize_single_line(derr),
                    theme.err_text(),
                )));
            }
            body.push_kv(
                "Transport:",
                "Direct P2P UDP (reveals public IP/UDP port; zero bytes relayed)",
                theme.dim(),
                theme,
            );
            body.push_blank();
            let mut action_spans = Vec::new();
            if debouncing {
                action_spans.push(Span::styled("[Enter]", theme.dim()));
                action_spans.push(Span::styled(" Wait 500ms...   ", theme.dim()));
            } else if dest_dir.is_some() {
                action_spans.push(Span::styled("[Enter]", theme.bar()));
                action_spans.push(Span::styled(" Accept & Save   ", theme.base()));
            }
            action_spans.push(Span::styled("[d]", theme.warn()));
            action_spans.push(Span::styled(" Decline   ", theme.base()));
            action_spans.push(Span::styled("[Esc]", theme.dim()));
            action_spans.push(Span::styled(" Keep pending", theme.dim()));
            body.push_wrapped(Line::from(action_spans));
            body.push_error(error.as_deref(), theme);
            body.push_blank();
            body.push_wrapped(Line::from(Span::styled(
                format!(
                    "Different folder? Press Esc and run: hogman receive {} --dir <path>",
                    sanitize_single_line(short_id),
                ),
                theme.dim(),
            )));
        }
        ModalState::Help => {
            let rows = [
                ("1-4 / Tab / S-Tab", "Focus left panels ([1]..[4])"),
                (
                    "j/k or ↑/↓, g/G",
                    "Move list selection (k is Up — never Kick)",
                ),
                (
                    "[ / ] or ←/→",
                    "Switch right tab (Details / Messages / Activity)",
                ),
                ("Ctrl-U/D, J/K, PgUp/Dn", "Scroll right pane"),
                ("o / c", "Open PO Box door / Close door or cancel [XFR]"),
                (
                    "a / Enter in [4]",
                    "Review knock / incoming send [SND] / device-add",
                ),
                ("Enter / Space", "Expand/collapse member in [2] / inspect"),
                ("x / d", "Kick member/device ([2]) / Remove share ([3])"),
                ("n", "Publish new local share ([3], local hosts)"),
                ("O", "Open selected web/folder share in browser ([3])"),
                ("m / s", "Compose Direct Message / #pen Shout"),
                ("U / L", "Unlock / Lock local owner vault (5m idle / sleep)"),
                ("y", "Copy allowlisted item via OSC 52 / local pbcopy"),
                ("r / D", "Sync pen + inbox + approvals / Run doctor"),
                (
                    "? / q / Ctrl-C",
                    "Toggle help / Exit cleanly (keeps open doors)",
                ),
            ];
            for (keys, desc) in rows {
                body.push_wrapped(Line::from(vec![
                    Span::styled(format!("{keys:<24}"), theme.bright()),
                    Span::styled(desc, theme.base()),
                ]));
            }
            body.push_blank();
            body.push_wrapped(Line::from(Span::styled(
                "Mouse capture is OFF: native terminal select/copy and Cmd+click OSC 8 links work.",
                theme.dim(),
            )));
            body.push_wrapped(Line::from(Span::styled(
                "Press [Esc] or [?] to close.",
                theme.dim(),
            )));
        }
    }

    // Render pre-wrapped lines directly WITHOUT `.wrap(...)` so `cursor_pos` matches rendered rows 1:1.
    frame.render_widget(Paragraph::new(body.lines).style(theme.base()), inner);
    out.cursor_pos = body.cursor_pos.filter(|p| {
        p.x >= inner.x && p.x < inner.right() && p.y >= inner.y && p.y < inner.bottom()
    });
}

/// Renders the full-width borderless `OpenDoorLive` band strictly at `x = 0` with ZERO left/right
/// side borders (`│`), so terminal drag-selection never captures box-drawing characters.
fn render_open_door_live_band(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &TuiState,
    pen_slug: &str,
    theme: &Theme,
    out: &mut RenderOutput,
) {
    // Strictly match the modal's `pen_slug` — never fall back to another pen's active door.
    let Some(door): Option<&ActiveDoorView> = state
        .active_door
        .as_ref()
        .filter(|d| d.pen_slug == pen_slug)
    else {
        return;
    };

    let key = sanitize_single_line(&door.door_code);
    let width = usize::from(area.width).max(1);
    let key_chunks: Vec<String> = if key.is_empty() {
        vec![String::new()]
    } else {
        key.chars()
            .collect::<Vec<char>>()
            .chunks(width)
            .map(|c| c.iter().collect::<String>())
            .collect()
    };
    let is_own_device = door.door_kind == DoorKind::AddOwnDevice;
    let is_owner_own_device = is_own_device
        && state
            .snapshot
            .dashboard
            .pens
            .iter()
            .any(|p| p.pen_slug == pen_slug && p.local_is_owner);
    let key_rows = u16::try_from(key_chunks.len()).unwrap_or(1);
    let base_rows: u16 = if is_owner_own_device { 7 } else { 6 };
    let desired_h = base_rows.saturating_add(key_rows).min(area.height);
    let band_y = area
        .y
        .saturating_add(area.height.saturating_sub(desired_h) / 2);
    // Strictly `x = 0` and full `area.width` with ZERO left/right borders!
    let band_rect = Rect::new(area.x, band_y, area.width, desired_h);
    out.modal_rect = Some(band_rect);

    frame.render_widget(Clear, band_rect);
    let block = Block::default()
        .borders(Borders::TOP | Borders::BOTTOM)
        .border_type(BorderType::Thick)
        .border_style(theme.warn())
        .style(theme.base());
    let inner = block.inner(band_rect);
    frame.render_widget(block, band_rect);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let role = sanitize_single_line(&door.role_label);
    let pen = sanitize_single_line(&door.pen_slug);
    let expires = sanitize_single_line(&door.expires_label);

    let buf_label = if door.max_knocks == 1 {
        format!("{}/1 single-use", door.knocks_count)
    } else {
        format!("{}/{} pending", door.knocks_count, door.max_knocks)
    };
    let mut lines: Vec<Line<'static>> = Vec::with_capacity(usize::from(inner.height));
    lines.push(Line::from(Span::styled(
        format!("[DOOR OPEN · {role} · {pen} · {expires} · {buf_label}]"),
        theme.banner(),
    )));
    if is_own_device {
        lines.push(Line::from(vec![
            Span::styled("Other device runs: ", theme.dim()),
            Span::styled("hogman knock --stdin", theme.bright()),
            Span::styled(" (paste key; no handle needed)", theme.dim()),
        ]));
    } else {
        lines.push(Line::from(vec![
            Span::styled("Joining device runs: ", theme.dim()),
            Span::styled("hogman knock", theme.bright()),
            Span::styled(" (paste key at prompt, or ", theme.dim()),
            Span::styled("hogman knock --stdin", theme.bright()),
            Span::styled(")", theme.dim()),
        ]));
    }

    // Emit the 94-char `hgd1.` key starting at column `x = 0` with zero side padding or borders.
    for chunk in key_chunks {
        lines.push(Line::from(Span::styled(chunk, theme.bright())));
    }

    if area.width < DOOR_KEY_RECOMMENDED_COLS {
        lines.push(Line::from(Span::styled(
            "Terminal < 94 cols — press [y] to copy without wrap newlines",
            theme.warn(),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            "Width >= 94 cols — single unbroken line (drag-select or press [y] to copy)",
            theme.ok(),
        )));
    }
    if is_owner_own_device {
        lines.push(Line::from(vec![
            Span::styled("To host on that box: ", theme.dim()),
            Span::styled("hogman server enable <handle> <device-name>", theme.bright()),
            Span::styled(" (after approval)", theme.dim()),
        ]));
    }

    lines.push(Line::from(vec![
        Span::styled("[y]", theme.bright()),
        Span::styled(" Copy key   ", theme.base()),
        Span::styled("[c]", theme.err()),
        Span::styled(" Close door & wipe pending   ", theme.base()),
        Span::styled("[Esc]", theme.dim()),
        Span::styled(" Keep open in background", theme.dim()),
    ]));

    frame.render_widget(Paragraph::new(lines).style(theme.base()), inner);
}

/// Renders one horizontally scrolled single-line editable [`ModalInput`] row, preserving spaces
/// typed by the operator and measuring windowing & cursor column in terminal display columns.
#[allow(clippy::too_many_arguments)]
fn render_modal_input_line(
    prompt: &str,
    input: &ModalInput,
    area_x: u16,
    line_y: u16,
    area_width: u16,
    area_bottom: u16,
    prompt_style: Style,
    theme: &Theme,
    active: bool,
) -> (Line<'static>, Option<Position>) {
    let max_cols = usize::from(area_width);
    if max_cols == 0 {
        return (Line::from(""), None);
    }

    let prompt_fit = if display_width(prompt) >= max_cols {
        truncate_to_width(prompt, max_cols.saturating_sub(1))
    } else {
        prompt.to_owned()
    };
    let prompt_w = display_width(&prompt_fit);
    let avail = max_cols.saturating_sub(prompt_w);

    let cursor_byte = input.cursor.min(input.text.len());
    let before_escaped = escape_live_input_preserving_spaces(&input.text[..cursor_byte]);
    let after_escaped = escape_live_input_preserving_spaces(&input.text[cursor_byte..]);

    let mut chars: Vec<(char, usize)> =
        Vec::with_capacity(before_escaped.len() + after_escaped.len());
    for ch in before_escaped.chars() {
        chars.push((ch, char_display_width(ch)));
    }
    let cursor_idx = chars.len();
    for ch in after_escaped.chars() {
        chars.push((ch, char_display_width(ch)));
    }

    let mut start_idx = 0usize;
    let mut before_w: usize = chars[..cursor_idx].iter().map(|(_, w)| *w).sum();
    let max_cursor_offset = avail.saturating_sub(1);
    while start_idx < cursor_idx && before_w > max_cursor_offset {
        before_w = before_w.saturating_sub(chars[start_idx].1);
        start_idx += 1;
    }

    let mut visible = String::new();
    let mut vis_w = 0usize;
    for &(ch, w) in &chars[start_idx..] {
        if vis_w + w > avail {
            break;
        }
        visible.push(ch);
        vis_w += w;
    }

    let input_style = if active {
        theme.input_active()
    } else {
        theme.base()
    };
    let pad_w = avail.saturating_sub(vis_w);
    let mut spans = vec![
        Span::styled(prompt_fit, prompt_style),
        Span::styled(visible, input_style),
    ];
    if active && pad_w > 0 && theme.has_surface_bg() {
        spans.push(Span::styled(" ".repeat(pad_w), input_style));
    }
    let line = Line::from(spans);
    let pos = if active && line_y < area_bottom {
        let col = prompt_w.saturating_add(before_w);
        let max_x = area_x.saturating_add(area_width.saturating_sub(1));
        let cx = area_x
            .saturating_add(u16::try_from(col).unwrap_or(u16::MAX))
            .min(max_x);
        Some(Position::new(cx, line_y))
    } else {
        None
    };
    (line, pos)
}

fn centered_rect(area: Rect, desired_w: u16, desired_h: u16) -> Rect {
    let w = desired_w.min(area.width);
    let h = desired_h.min(area.height);
    let x = area.x.saturating_add(area.width.saturating_sub(w) / 2);
    let y = area.y.saturating_add(area.height.saturating_sub(h) / 2);
    Rect::new(x, y, w, h)
}

fn format_spaced_sas(sas: &str) -> String {
    sanitize_single_line(sas)
        .chars()
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join(" ")
}
