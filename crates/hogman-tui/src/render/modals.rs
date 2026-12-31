//! Declarative inline modal renderer (`ModalSpec`) with deterministic pre-wrapping and
//! viewport-bounded cursor tracking, plus the bespoke full-width borderless `OpenDoorLive` band.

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
    NewShareField, TuiState,
};
use super::super::theme::Theme;
use super::{
    DOOR_KEY_RECOMMENDED_COLS, RenderOutput, char_display_width, display_width, kv_hanging_indent,
    kv_line, truncate_to_width, wrap_line_to_width, wrap_line_with_hanging_indent,
};

#[derive(Clone, Copy)]
enum ModalTone {
    Focus,
    Warn,
    Danger,
}

impl ModalTone {
    fn style(self, theme: &Theme) -> Style {
        match self {
            Self::Focus => theme.border_focus(),
            Self::Warn => theme.warn(),
            Self::Danger => theme.err(),
        }
    }
}

enum ModalSection<'a> {
    SasBanner {
        code: &'a str,
        subtitle: &'static str,
    },
    Blank,
    Kv(&'static str, String, Style),
    Warning(String),
    Line(Line<'static>),
    Input {
        prompt: String,
        input: &'a ModalInput,
        style: Style,
        active: bool,
    },
}

enum ModalFooter {
    ConfirmCancel,
    Custom(Vec<(&'static str, Style, &'static str, Style)>),
    None,
}

struct ModalSpec<'a> {
    title: String,
    tone: ModalTone,
    width: u16,
    height: u16,
    sections: Vec<ModalSection<'a>>,
    error: Option<&'a str>,
    footer: ModalFooter,
}

impl<'a> ModalSpec<'a> {
    fn new(title: String, tone: ModalTone, width: u16, height: u16) -> Self {
        Self {
            title,
            tone,
            width,
            height,
            sections: Vec::new(),
            error: None,
            footer: ModalFooter::ConfirmCancel,
        }
    }

    fn blank(mut self) -> Self {
        self.sections.push(ModalSection::Blank);
        self
    }

    fn kv(mut self, label: &'static str, value: impl Into<String>, style: Style) -> Self {
        self.sections.push(ModalSection::Kv(label, value.into(), style));
        self
    }

    fn text(mut self, msg: impl Into<String>, style: Style) -> Self {
        self.sections.push(ModalSection::Line(Line::from(Span::styled(msg.into(), style))));
        self
    }

    fn line(mut self, line: Line<'static>) -> Self {
        self.sections.push(ModalSection::Line(line));
        self
    }

    fn warn(mut self, msg: impl Into<String>) -> Self {
        self.sections.push(ModalSection::Warning(msg.into()));
        self
    }

    fn sas(mut self, code: &'a str, subtitle: &'static str) -> Self {
        self.sections.push(ModalSection::SasBanner { code, subtitle });
        self
    }

    fn input(
        mut self,
        prompt: impl Into<String>,
        input: &'a ModalInput,
        style: Style,
        active: bool,
    ) -> Self {
        self.sections.push(ModalSection::Input {
            prompt: prompt.into(),
            input,
            style,
            active,
        });
        self
    }

    fn error(mut self, err: Option<&'a str>) -> Self {
        self.error = err;
        self
    }

    fn footer(mut self, footer: ModalFooter) -> Self {
        self.footer = footer;
        self
    }
}

fn restore_identity_warning(handle: &str, mid_hex: &str, suffix: &str) -> String {
    let h = sanitize_single_line(handle);
    format!(
        "RESTORES @{h}'s original identity (member_id {}) — they will inherit all app accounts keyed to @{h}{suffix}",
        sanitize_single_line(mid_hex),
    )
}

const fn kick_prompt(debouncing: bool, require_exact_kick: bool) -> &'static str {
    if debouncing {
        "Wait 500ms... "
    } else if require_exact_kick {
        "Type exact KICK + Enter: "
    } else {
        "Type y or KICK + Enter: "
    }
}

fn build_modal_spec<'a>(modal: &'a ModalState, theme: &Theme, debouncing: bool) -> ModalSpec<'a> {
    let prompt_style = |danger: bool| {
        if debouncing {
            theme.dim()
        } else if danger {
            theme.err()
        } else {
            theme.bright()
        }
    };
    let toggle_style = |active: bool| if active { theme.bar() } else { theme.dim() };
    let field_style = |active: bool| if active { theme.bright() } else { theme.dim() };

    match modal {
        ModalState::OpenDoorConfig {
            pen_slug,
            local_is_owner,
            door_kind,
            ttl_preset,
            error,
        } => {
            let mut spec = ModalSpec::new(
                format!(" Open PO Box Door · {} ", sanitize_single_line(pen_slug)),
                ModalTone::Focus,
                72,
                13,
            );
            if *local_is_owner {
                let is_friend = *door_kind == DoorKind::JoinPen;
                spec = spec
                    .line(Line::from(vec![
                        Span::styled(format!("{:<14}", "Door for:"), theme.dim()),
                        Span::styled(" [ Friend ] ", toggle_style(is_friend)),
                        Span::styled(" [ Own Device ] ", toggle_style(!is_friend)),
                        Span::styled(" (↑/↓ or Tab)", theme.dim()),
                    ]))
                    .kv(
                        "Mode:",
                        if is_friend {
                            "JoinPen (owner — streams knocks until closed)"
                        } else {
                            "AddOwnDevice (own device — single-use)"
                        },
                        theme.bright(),
                    );
            } else {
                spec = spec.kv("Kind:", "AddOwnDevice (member — single-use)", theme.bright());
            }
            let mut ttl_spans = vec![Span::styled(format!("{:<14}", "Duration:"), theme.dim())];
            for preset in DoorTtlPreset::ALL {
                ttl_spans.push(Span::styled(
                    format!(" [ {} ] ", preset.label()),
                    toggle_style(*ttl_preset == preset),
                ));
            }
            ttl_spans.push(Span::styled(" (←/→)", theme.dim()));
            spec.line(Line::from(ttl_spans))
                .blank()
                .text(
                    "Press c anytime to close door & wipe all pending knocks.",
                    theme.dim(),
                )
                .error(error.as_deref())
                .footer(ModalFooter::Custom(vec![
                    ("[Enter]", theme.bar(), " Open Door   ", theme.base()),
                    ("[Esc]", theme.dim(), " Cancel", theme.dim()),
                ]))
        }
        ModalState::OpenDoorAlreadyExists {
            pen_slug,
            door_id_hex,
            expires_at_unix,
        } => {
            let short_id: String = sanitize_single_line(door_id_hex).chars().take(12).collect();
            let rem = format_remaining_ttl(*expires_at_unix, crate::ops::unix_now_secs());
            let pen = sanitize_single_line(pen_slug);
            ModalSpec::new(format!(" Door Already Open · {pen} "), ModalTone::Warn, 66, 11)
                .line(Line::from(vec![
                    Span::styled("DOOR OPEN: ", theme.warn()),
                    Span::styled(
                        format!(
                            "Door ({short_id}…) is already open on '{pen}' ({rem}), but its local door key secret is unavailable on this device."
                        ),
                        theme.base(),
                    ),
                ]))
                .blank()
                .text(
                    "Single-door policy allows one open door per pen per device. Close it to open a fresh door.",
                    theme.dim(),
                )
                .footer(ModalFooter::Custom(vec![
                    ("[c]", theme.warn(), " Close existing door & open new   ", theme.base()),
                    ("[Esc]", theme.dim(), " Keep open", theme.dim()),
                ]))
        }
        ModalState::ApproveKnock {
            pen_slug,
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
            let kind = match door_kind {
                DoorKind::JoinPen => "JoinPen",
                DoorKind::AddOwnDevice => "AddOwnDevice",
            };
            let is_restore = pending_restore_member_id.is_some();
            let mut spec = ModalSpec::new(
                format!(" Approve {kind} · {} ", sanitize_single_line(pen_slug)),
                if is_restore { ModalTone::Danger } else { ModalTone::Warn },
                76,
                if is_restore { 23 } else { 18 },
            )
            .sas(sas_code, "Compare with joining device — approve ONLY if identical");
            if let Some(mid_hex) = pending_restore_member_id.as_deref() {
                let h = sanitize_single_line(handle);
                spec = spec
                    .blank()
                    .warn(restore_identity_warning(handle, mid_hex, &format!(" (Step 2 requires typing '{h}').")));
            }
            let (role_str, role_style) = if *is_owner_handle_collision {
                ("[!OWN] OWNER-HANDLE collision (host forced OFF; Step 2 OWNER-HANDLE)", theme.err_text())
            } else if *client_only {
                ("client-only (--client-only; Tab to enable hosting)", theme.base())
            } else if *wants_host || *door_kind == DoorKind::AddOwnDevice {
                ("desktop (hosting enabled; Tab for client-only)", theme.bright())
            } else {
                ("client-only", theme.base())
            };
            let prompt = match (*door_kind == DoorKind::AddOwnDevice, debouncing) {
                (true, true) => "Wait 500ms... Type 6-digit verify code: ",
                (true, false) => "Type 6-digit verify code + Enter (or n to decline): ",
                (false, true) => "Wait 500ms... [y/N]: ",
                (false, false) => "Does code match? [y/N]: ",
            };
            spec.blank()
                .kv("Handle:", format!("@{}", sanitize_single_line(handle)), theme.bright())
                .kv("Device:", sanitize_single_line(device_name), theme.base())
                .kv("Role:", role_str, role_style)
                .kv("Key ID:", sanitize_single_line(fingerprint), theme.bright())
                .blank()
                .input(prompt, input, prompt_style(false), true)
                .error(error.as_deref())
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
            let (h, d, p) = (
                sanitize_single_line(handle),
                sanitize_single_line(device_name),
                sanitize_single_line(pen_slug),
            );
            let spec = if let Some(mid_hex) = restore_member_id.as_deref() {
                ModalSpec::new(format!(" IDENTITY RESTORE · @{h} "), ModalTone::Danger, 76, 16)
                    .warn(restore_identity_warning(handle, mid_hex, "."))
                    .text(
                        format!("Device '{d}' on '{p}' will be bound to @{h}'s original member_id."),
                        theme.base(),
                    )
            } else {
                ModalSpec::new(
                    format!(" SECURITY ESCALATION · {required_token} "),
                    ModalTone::Danger,
                    72,
                    14,
                )
                .warn(format!(
                    "Join request for @{h} / {d} uses the owner's handle on '{p}'; host role forced OFF."
                ))
            };
            let prompt = if debouncing {
                format!("Wait 500ms... Type {required_token}: ")
            } else {
                format!("Type exact {required_token} + Enter: ")
            };
            spec.blank()
                .kv("Key ID:", sanitize_single_line(fingerprint), theme.bright())
                .blank()
                .input(prompt, input, prompt_style(true), true)
                .error(error.as_deref())
        }
        ModalState::ApproveOwnerDeviceAdd {
            pen_slug,
            authoritative_handle,
            requester_device_name,
            new_device_name,
            fingerprint,
            client_only,
            input,
            error,
            ..
        } => ModalSpec::new(
            format!(" Approve Owner Device-Add · {} ", sanitize_single_line(pen_slug)),
            ModalTone::Warn,
            72,
            14,
        )
        .kv(
            "Handle:",
            format!("@{} (authoritative directory handle)", sanitize_single_line(authoritative_handle)),
            theme.bright(),
        )
        .kv(
            "Via Device:",
            format!("{} (SAS already verified by member)", sanitize_single_line(requester_device_name)),
            theme.base(),
        )
        .kv(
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
        )
        .kv("Key ID:", sanitize_single_line(fingerprint), theme.bright())
        .blank()
        .input(
            if debouncing { "Wait 500ms... [y/N]: " } else { "Approve this device? [y/N]: " },
            input,
            prompt_style(false),
            true,
        )
        .error(error.as_deref()),
        ModalState::ApproveBackfill {
            pen_slug,
            handle,
            device_name,
            fingerprint,
            is_owner_handle_collision,
            pending_restore_member_id,
            input,
            error,
            ..
        } => {
            let is_restore = pending_restore_member_id.is_some();
            let mut spec = ModalSpec::new(
                format!(" Approve Directory Backfill · {} ", sanitize_single_line(pen_slug)),
                if is_restore { ModalTone::Danger } else { ModalTone::Warn },
                76,
                if is_restore { 19 } else { 15 },
            )
            .text(
                "Device is already active in Layer-0 but missing its encrypted directory entry.",
                theme.base(),
            )
            .blank()
            .kv("Handle:", format!("@{}", sanitize_single_line(handle)), theme.bright())
            .kv("Device:", sanitize_single_line(device_name), theme.base())
            .kv("Key ID:", sanitize_single_line(fingerprint), theme.bright());
            if let Some(mid_hex) = pending_restore_member_id.as_deref() {
                spec = spec.blank().warn(restore_identity_warning(handle, mid_hex, "."));
            } else if *is_owner_handle_collision {
                spec = spec.blank().warn("Uses owner's handle — host role forced OFF.");
            }
            let prompt = if debouncing {
                "Wait 500ms... ".to_owned()
            } else if is_restore {
                let req = hogman_dag::normalize_member_handle_for_write(handle)
                    .unwrap_or_else(|_| handle.clone());
                format!("Type exact {} + Enter: ", sanitize_single_line(&req))
            } else if *is_owner_handle_collision {
                "Type exact OWNER-HANDLE + Enter: ".to_owned()
            } else {
                "Backfill directory entry? [y/N]: ".to_owned()
            };
            spec.blank()
                .input(prompt, input, prompt_style(*is_owner_handle_collision || is_restore), true)
                .error(error.as_deref())
        }
        ModalState::ApproveOwnDeviceBackfill {
            pen_slug,
            handle,
            device_name,
            fingerprint,
            sas_code,
            input,
            error,
            ..
        } => ModalSpec::new(
            format!(" Verify Own-Device Backfill · {} ", sanitize_single_line(pen_slug)),
            ModalTone::Warn,
            72,
            19,
        )
        .sas(sas_code, "Device is already active in Layer-0 but missing its owner directory entry")
        .blank()
        .kv("Handle:", format!("@{}", sanitize_single_line(handle)), theme.bright())
        .kv("Device:", sanitize_single_line(device_name), theme.base())
        .kv("Key ID:", sanitize_single_line(fingerprint), theme.bright())
        .blank()
        .input(
            if debouncing {
                "Wait 500ms... Type 6-digit verify code: "
            } else {
                "Type 6-digit verify code + Enter (or n to skip): "
            },
            input,
            prompt_style(false),
            true,
        )
        .error(error.as_deref()),
        ModalState::KickDevice {
            pen_slug,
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
            let own_tag = if *is_owner_handle { " [OWNER-HANDLE]" } else { "" };
            let extra = if *is_host { " Hosted shares on this server will stop serving." } else { "" };
            ModalSpec::new(
                format!(" Kick (Revoke) Device · {} ", sanitize_single_line(pen_slug)),
                ModalTone::Danger,
                72,
                15,
            )
            .kv(
                "Target:",
                format!("@{} / {}{host_tag}{own_tag}", sanitize_single_line(handle), sanitize_single_line(device_name)),
                theme.bright(),
            )
            .kv("Key ID:", sanitize_single_line(fingerprint), theme.base())
            .blank()
            .warn(format!("Appends irreversible Layer-0 RevokeDevice & rotates GMK immediately.{extra}"))
            .blank()
            .input(kick_prompt(debouncing, *require_exact_kick), input, prompt_style(true), true)
            .error(error.as_deref())
        }
        ModalState::KickMember {
            pen_slug,
            handle,
            devices,
            require_exact_kick,
            input,
            error,
            ..
        } => {
            const MAX_DISPLAYED: usize = 6;
            let count = devices.len();
            let noun = if count == 1 { "device" } else { "devices" };
            let host_tag = if *require_exact_kick { " [HOST]" } else { "" };
            let visible_rows = u16::try_from(count.min(MAX_DISPLAYED)).unwrap_or(6);
            let mut spec = ModalSpec::new(
                format!(" Kick (Revoke) Member · {} ", sanitize_single_line(pen_slug)),
                ModalTone::Danger,
                74,
                (14 + visible_rows + u16::from(count > MAX_DISPLAYED)).min(23),
            )
            .kv(
                "Target:",
                format!("@{} ({count} active {noun}){host_tag}", sanitize_single_line(handle)),
                theme.bright(),
            );
            for dev in devices.iter().take(MAX_DISPLAYED) {
                spec = spec.line(Line::from(vec![
                    Span::styled("  - ", theme.dim()),
                    Span::styled(sanitize_single_line(&dev.device_name), theme.bright()),
                    Span::styled(format!(" [{}]", sanitize_single_line(&dev.fingerprint)), theme.dim()),
                    Span::styled(
                        if dev.is_host { " [HOST]" } else { "" },
                        if dev.is_host { theme.err_text() } else { theme.base() },
                    ),
                ]));
            }
            if count > MAX_DISPLAYED {
                spec = spec.text(format!("  ... and {} more device(s)", count - MAX_DISPLAYED), theme.dim());
            }
            let extra = if *require_exact_kick {
                " Hosted shares on [HOST] devices will stop serving."
            } else {
                ""
            };
            spec.blank()
                .warn(format!(
                    "Atomically revokes all {count} {noun} in one Layer-0 op & rotates GMK immediately.{extra}"
                ))
                .blank()
                .input(kick_prompt(debouncing, *require_exact_kick), input, prompt_style(true), true)
                .error(error.as_deref())
        }
        ModalState::NewShare {
            pen_slug,
            pen_apex,
            active_field,
            slug,
            target,
            error,
        } => {
            let slug_raw = slug.as_str().trim().to_ascii_lowercase();
            let slug_preview = if slug_raw.is_empty() { "<slug>".to_owned() } else { sanitize_single_line(&slug_raw) };
            let fqdn_preview = format!(
                "https://{slug_preview}--{}.{}",
                sanitize_single_line(pen_slug),
                sanitize_single_line(pen_apex)
            );
            let slug_active = *active_field == NewShareField::Slug;
            let target_active = *active_field == NewShareField::Target;
            ModalSpec::new(
                format!(" New Local Share · {} ", sanitize_single_line(pen_slug)),
                ModalTone::Focus,
                74,
                15,
            )
            .input("Slug:          ", slug, field_style(slug_active), slug_active)
            .kv("Preview:", fqdn_preview, theme.ok())
            .blank()
            .input("Target:        ", target, field_style(target_active), target_active)
            .blank()
            .text(
                "Target: http://127.0.0.1:PORT or /local/dir (game/folder flags on CLI `hogman share`).",
                theme.dim(),
            )
            .error(error.as_deref())
            .footer(ModalFooter::Custom(vec![
                ("[Tab]", theme.bright(), " Next field   ", theme.dim()),
                ("[Enter]", theme.bar(), " Publish   ", theme.base()),
                ("[Esc]", theme.dim(), " Cancel", theme.dim()),
            ]))
        }
        ModalState::RemoveShare {
            pen_slug,
            share_slug,
            fqdn,
            input,
            error,
        } => ModalSpec::new(
            format!(" Remove Local Share · {} ", sanitize_single_line(pen_slug)),
            ModalTone::Danger,
            70,
            12,
        )
        .line(Line::from(vec![
            Span::styled("Unpublish ", theme.base()),
            Span::styled(sanitize_single_line(share_slug), theme.bright()),
            Span::styled(format!(" ({}) from this host immediately?", sanitize_single_line(fqdn)), theme.base()),
        ]))
        .blank()
        .input(
            if debouncing { "Wait 500ms... " } else { "Type y + Enter to remove: " },
            input,
            prompt_style(true),
            true,
        )
        .error(error.as_deref()),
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
            let mut spec = ModalSpec::new(
                format!(" Compose PO Box Message · {safe_pen} "),
                ModalTone::Focus,
                74,
                15,
            )
            .line(Line::from(vec![
                Span::styled(" [ Direct (@handle) ] ", toggle_style(*mode == ComposeMode::Direct)),
                Span::styled(" ", theme.base()),
                Span::styled(format!(" [ #{safe_pen} Shout ] "), toggle_style(*mode == ComposeMode::Shout)),
                Span::styled("  (Ctrl-T)", theme.dim()),
            ]))
            .blank();
            spec = match mode {
                ComposeMode::Direct => {
                    let rec_active = *active_field == ComposeField::Recipient;
                    spec.input("To (@handle): ", recipient, field_style(rec_active), rec_active)
                }
                ComposeMode::Shout if *is_owner => spec.text(
                    format!("[{}] Pin announcement (--pin)  (Ctrl-P)", if *pinned { "x" } else { " " }),
                    if *pinned { theme.warn() } else { theme.dim() },
                ),
                ComposeMode::Shout => spec.text(format!("To: #{safe_pen} (all pen members)"), theme.dim()),
            };
            let body_active = *mode == ComposeMode::Shout || *active_field == ComposeField::Body;
            spec.blank()
                .text("Message:", theme.dim())
                .input("> ", msg_body, field_style(body_active), body_active)
                .error(error.as_deref())
                .footer(ModalFooter::Custom(vec![
                    ("[Enter]", theme.bar(), " Send   ", theme.base()),
                    ("[Ctrl-T]", theme.dim(), " Mode   ", theme.dim()),
                    ("[Esc]", theme.dim(), " Cancel", theme.dim()),
                ]))
        }
        ModalState::UnlockOwnerVault {
            pen_slug,
            input,
            error,
            has_pending_action,
            ..
        } => {
            let safe_pen = sanitize_single_line(pen_slug);
            let mut spec = ModalSpec::new(
                format!(" Unlock Owner Vault · {safe_pen} "),
                ModalTone::Warn,
                70,
                13,
            )
            .text(format!("Enter local owner password for pen '{safe_pen}'."), theme.base())
            .text("Auto-locks after 5m idle, system sleep, 30m max, L, or exit.", theme.dim());
            if *has_pending_action {
                spec = spec.text("Your pending owner action will resume automatically after unlock.", theme.dim());
            }
            spec.blank()
                .input("Owner password: ", input, theme.bright(), true)
                .error(error.as_deref())
                .footer(ModalFooter::Custom(vec![
                    ("[Enter]", theme.bar(), " Unlock   ", theme.base()),
                    ("[Esc]", theme.dim(), " Cancel", theme.dim()),
                ]))
        }
        ModalState::Help => {
            const HELP_ROWS: [(&str, &str); 15] = [
                ("1-4 / Tab / S-Tab", "Focus left panels ([1]..[4])"),
                ("j/k or ↑/↓, g/G", "Move list selection (k is Up — never Kick)"),
                ("[ / ] or ←/→", "Switch right tab (Details / Messages / Activity)"),
                ("Ctrl-U/D, J/K, PgUp/Dn", "Scroll right pane"),
                ("o / c", "Open PO Box door / Close active door"),
                ("a / Enter in [4]", "Review knock or device-add request"),
                ("Enter / Space", "Expand/collapse member in [2] / inspect"),
                ("x / d", "Kick member/device ([2]) / Remove share ([3])"),
                ("n", "Publish new local share ([3], local hosts)"),
                ("O", "Open selected web/folder share in browser ([3])"),
                ("m / s", "Compose Direct Message / #pen Shout"),
                ("U / L", "Unlock / Lock local owner vault (5m idle / sleep)"),
                ("y", "Copy allowlisted item via OSC 52 / local pbcopy"),
                ("r / D", "Sync pen + inbox + approvals / Run doctor"),
                ("? / q / Ctrl-C", "Toggle help / Exit cleanly (keeps open doors)"),
            ];
            let mut spec = ModalSpec::new(
                " hogman vt100 · Keybindings (lazygit layout) ".to_owned(),
                ModalTone::Focus,
                76,
                22,
            );
            for (keys, desc) in HELP_ROWS {
                spec = spec.line(Line::from(vec![
                    Span::styled(format!("{keys:<24}"), theme.bright()),
                    Span::styled(desc, theme.base()),
                ]));
            }
            spec.blank()
                .text(
                    "Mouse capture is OFF: native terminal select/copy and Cmd+click OSC 8 links work.",
                    theme.dim(),
                )
                .text("Press [Esc] or [?] to close.", theme.dim())
                .footer(ModalFooter::None)
        }
        ModalState::OpenDoorLive { .. } => unreachable!("handled before build_modal_spec"),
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

    let spec = build_modal_spec(modal, theme, state.is_confirm_debounced(now));
    let border_style = spec.tone.style(theme);
    let popup = centered_rect(area, spec.width, spec.height);
    out.modal_rect = Some(popup);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Thick)
        .border_style(border_style)
        .padding(Padding::horizontal(1))
        .title(Span::styled(spec.title, border_style))
        .style(theme.base());
    let inner = block.inner(popup);
    frame.render_widget(block, popup);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let width = usize::from(inner.width).max(1);
    let mut lines: Vec<Line<'static>> = Vec::new();
    let mut cursor_pos: Option<Position> = None;
    for section in spec.sections {
        match section {
            ModalSection::SasBanner { code, subtitle } => {
                let spaced: String = sanitize_single_line(code)
                    .chars()
                    .map(|c| c.to_string())
                    .collect::<Vec<_>>()
                    .join(" ");
                let body = format!("  VERIFY CODE:  {spaced}  ");
                let box_w = display_width(&body).min(width.saturating_sub(2));
                for (text, style) in [
                    (format!("╔{}╗", "═".repeat(box_w)), theme.warn()),
                    (format!("║{}║", truncate_to_width(&body, box_w)), theme.banner()),
                    (format!("╚{}╝", "═".repeat(box_w)), theme.warn()),
                    (subtitle.to_owned(), theme.base()),
                ] {
                    lines.extend(wrap_line_to_width(
                        Line::from(Span::styled(text, style)).alignment(Alignment::Center),
                        width,
                    ));
                }
            }
            ModalSection::Blank => lines.push(Line::from("")),
            ModalSection::Kv(label, val, style) => {
                lines.extend(wrap_line_with_hanging_indent(
                    kv_line(label, val, style, theme),
                    width,
                    kv_hanging_indent(label),
                ));
            }
            ModalSection::Warning(msg) => {
                lines.extend(wrap_line_to_width(
                    Line::from(vec![
                        Span::styled("WARNING: ", theme.err()),
                        Span::styled(msg, theme.err_text()),
                    ]),
                    width,
                ));
            }
            ModalSection::Line(line) => lines.extend(wrap_line_to_width(line, width)),
            ModalSection::Input {
                prompt,
                input,
                style,
                active,
            } => {
                let line_y = inner.y.saturating_add(u16::try_from(lines.len()).unwrap_or(u16::MAX));
                let (input_line, pos) = render_input_line(
                    &prompt,
                    input,
                    inner.x,
                    line_y,
                    inner.width,
                    inner.bottom(),
                    style,
                    theme,
                    active,
                );
                lines.push(input_line);
                if input.is_masked() || pos.is_some() {
                    cursor_pos = pos;
                }
            }
        }
    }
    if let Some(err) = spec.error {
        lines.extend(wrap_line_to_width(
            Line::from(Span::styled(sanitize_single_line(err), theme.err_text())),
            width,
        ));
    }
    let footer_items = match spec.footer {
        ModalFooter::ConfirmCancel => Some(vec![
            ("[Enter]", theme.bar(), " Confirm   ", theme.base()),
            ("[Esc]", theme.dim(), " Cancel", theme.dim()),
        ]),
        ModalFooter::Custom(items) => Some(items),
        ModalFooter::None => None,
    };
    if let Some(items) = footer_items {
        lines.push(Line::from(""));
        let spans = items
            .into_iter()
            .flat_map(|(k, ks, lbl, ls)| [Span::styled(k, ks), Span::styled(lbl, ls)])
            .collect::<Vec<_>>();
        lines.extend(wrap_line_to_width(Line::from(spans), width));
    }

    frame.render_widget(Paragraph::new(lines).style(theme.base()), inner);
    out.cursor_pos = cursor_pos.filter(|p| {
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
            .map(|c| c.iter().collect())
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
    let desired_h = (if is_owner_own_device { 7u16 } else { 6u16 })
        .saturating_add(u16::try_from(key_chunks.len()).unwrap_or(1))
        .min(area.height);
    let band_rect = Rect::new(
        area.x,
        area.y.saturating_add(area.height.saturating_sub(desired_h) / 2),
        area.width,
        desired_h,
    );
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

    let buf_label = if door.max_knocks == 1 {
        format!("{}/1 single-use", door.knocks_count)
    } else {
        format!("{}/{} pending", door.knocks_count, door.max_knocks)
    };
    let mut lines = vec![
        Line::from(Span::styled(
            format!(
                "[DOOR OPEN · {} · {} · {} · {buf_label}]",
                sanitize_single_line(&door.role_label),
                sanitize_single_line(&door.pen_slug),
                sanitize_single_line(&door.expires_label),
            ),
            theme.banner(),
        )),
        if is_own_device {
            Line::from(vec![
                Span::styled("Other device runs: ", theme.dim()),
                Span::styled("hogman knock --stdin", theme.bright()),
                Span::styled(" (paste key; no handle needed)", theme.dim()),
            ])
        } else {
            Line::from(vec![
                Span::styled("Joining device runs: ", theme.dim()),
                Span::styled("hogman knock", theme.bright()),
                Span::styled(" (paste key at prompt, or ", theme.dim()),
                Span::styled("hogman knock --stdin", theme.bright()),
                Span::styled(")", theme.dim()),
            ])
        },
    ];
    lines.extend(
        key_chunks
            .into_iter()
            .map(|chunk| Line::from(Span::styled(chunk, theme.bright()))),
    );
    lines.push(if area.width < DOOR_KEY_RECOMMENDED_COLS {
        Line::from(Span::styled(
            "Terminal < 94 cols — press [y] to copy without wrap newlines",
            theme.warn(),
        ))
    } else {
        Line::from(Span::styled(
            "Width >= 94 cols — single unbroken line (drag-select or press [y] to copy)",
            theme.ok(),
        ))
    });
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

#[allow(clippy::too_many_arguments)]
fn render_input_line(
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
    const PULSE_FRAMES: [&str; 3] = ["[•  ]", "[ • ]", "[  •]"];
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

    let (visible, vis_w, cursor_offset, show_cursor, input_style) = if input.is_masked() {
        let indicator = if input.is_empty() {
            ""
        } else {
            PULSE_FRAMES[usize::from(input.activity_tick()) % PULSE_FRAMES.len()]
        };
        let vis = truncate_to_width(indicator, avail);
        let vw = display_width(&vis);
        // Hide cursor once non-empty so terminal cursor column can NEVER reveal password length.
        (vis, vw, 0usize, input.is_empty(), theme.input_active())
    } else {
        let text = input.as_str();
        let cursor_byte = input.cursor.min(text.len());
        let before = escape_live_input_preserving_spaces(&text[..cursor_byte]);
        let after = escape_live_input_preserving_spaces(&text[cursor_byte..]);
        let mut chars: Vec<(char, usize)> = before
            .chars()
            .map(|ch| (ch, char_display_width(ch)))
            .collect();
        let cursor_idx = chars.len();
        chars.extend(after.chars().map(|ch| (ch, char_display_width(ch))));

        let mut start_idx = 0usize;
        let mut before_w: usize = chars[..cursor_idx].iter().map(|(_, w)| *w).sum();
        let max_cursor_offset = avail.saturating_sub(1);
        while start_idx < cursor_idx && before_w > max_cursor_offset {
            before_w = before_w.saturating_sub(chars[start_idx].1);
            start_idx += 1;
        }
        let mut vis = String::new();
        let mut vw = 0usize;
        for &(ch, w) in &chars[start_idx..] {
            if vw + w > avail {
                break;
            }
            vis.push(ch);
            vw += w;
        }
        let style = if active { theme.input_active() } else { theme.base() };
        (vis, vw, before_w, active, style)
    };

    let pad_w = avail.saturating_sub(vis_w);
    let mut spans = vec![
        Span::styled(prompt_fit, prompt_style),
        Span::styled(visible, input_style),
    ];
    if (input.is_masked() || active) && pad_w > 0 && theme.has_surface_bg() {
        spans.push(Span::styled(" ".repeat(pad_w), input_style));
    }
    let pos = if show_cursor && line_y < area_bottom {
        let max_x = area_x.saturating_add(area_width.saturating_sub(1));
        let cx = area_x
            .saturating_add(u16::try_from(prompt_w.saturating_add(cursor_offset)).unwrap_or(u16::MAX))
            .min(max_x);
        Some(Position::new(cx, line_y))
    } else {
        None
    };
    (Line::from(spans), pos)
}

fn centered_rect(area: Rect, desired_w: u16, desired_h: u16) -> Rect {
    let w = desired_w.min(area.width);
    let h = desired_h.min(area.height);
    Rect::new(
        area.x.saturating_add(area.width.saturating_sub(w) / 2),
        area.y.saturating_add(area.height.saturating_sub(h) / 2),
        w,
        h,
    )
}
