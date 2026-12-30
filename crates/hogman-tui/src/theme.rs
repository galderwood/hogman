//! DEC VT100 phosphor color themes (`amber`, `green`, `white`), terminal-native palette
//! (`terminal`), terminal color-capability detection (`TrueColor` / `Color256` / `Basic16`),
//! and strict `NO_COLOR` monochrome fallback.

use ratatui::style::{Color, Modifier, Style};

use super::config::Vt100ThemePreset;

/// Terminal color capability detected from standard environment variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorCapability {
    /// Full 24-bit TrueColor (`SGR 38;2;r;g;b` / `48;2;r;g;b`).
    TrueColor,
    /// 256-color xterm palette (`SGR 38;5;n` / `48;5;n`).
    Color256,
    /// Basic 16-color ANSI palette / terminal-native default colors.
    Basic16,
}

/// Terminal emulators that unconditionally support 24-bit TrueColor even when `COLORTERM` is
/// unset.
///
/// `Apple_Terminal` is intentionally omitted (and NOT blanket-excluded): macOS 26+ `Terminal.app`
/// advertises `COLORTERM=truecolor` and receives full 24-bit TrueColor, while pre-macOS 26
/// `Terminal.app` (`TERM_PROGRAM=Apple_Terminal`, `COLORTERM` unset, `TERM=xterm-256color`)
/// downgrades cleanly to [`ColorCapability::Color256`] without 24-bit SGR bleed.
const TRUECOLOR_TERM_PROGRAMS: &[&str] = &[
    "iTerm.app",
    "WezTerm",
    "ghostty",
    "vscode",
    "Alacritty",
    "kitty",
    "Hyper",
    "WarpTerminal",
];

/// Pure, testable terminal color-capability detection from explicit environment values.
pub fn detect_color_capability_from(
    colorterm: Option<&str>,
    term_program: Option<&str>,
    wt_session: Option<&str>,
    term: Option<&str>,
) -> ColorCapability {
    if let Some(ct) = colorterm {
        let normalized = ct.trim().to_ascii_lowercase();
        if normalized == "truecolor" || normalized == "24bit" {
            return ColorCapability::TrueColor;
        }
    }
    if wt_session.is_some_and(|s| !s.trim().is_empty()) {
        return ColorCapability::TrueColor;
    }
    if let Some(tp) = term_program {
        let trimmed = tp.trim();
        if TRUECOLOR_TERM_PROGRAMS.contains(&trimmed) {
            return ColorCapability::TrueColor;
        }
    }
    if term.is_some_and(|t| t.to_ascii_lowercase().contains("256color")) {
        return ColorCapability::Color256;
    }
    ColorCapability::Basic16
}

/// Detects the active terminal's color capability from `COLORTERM`, `TERM_PROGRAM`, `WT_SESSION`,
/// and `TERM`.
pub fn detect_color_capability() -> ColorCapability {
    let colorterm = std::env::var("COLORTERM").ok();
    let term_program = std::env::var("TERM_PROGRAM").ok();
    let wt_session = std::env::var("WT_SESSION").ok();
    let term = std::env::var("TERM").ok();
    detect_color_capability_from(
        colorterm.as_deref(),
        term_program.as_deref(),
        wt_session.as_deref(),
        term.as_deref(),
    )
}

/// Maps an 8-bit sRGB triple to the nearest xterm-256 palette index (`16..=255`) by exact
/// squared Euclidean RGB distance across the 6×6×6 color cube (`16..=231`) and the 24-step
/// grayscale ramp (`232..=255`).
pub const fn rgb_to_xterm256(r: u8, g: u8, b: u8) -> u8 {
    const CUBE_LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];

    let mut best_idx: u8 = 16;
    let mut best_dist: u32 = u32::MAX;

    let mut ri: usize = 0;
    while ri < 6 {
        let cr = CUBE_LEVELS[ri];
        let dr = (r as i32) - (cr as i32);
        let dr2 = (dr * dr) as u32;
        let mut gi: usize = 0;
        while gi < 6 {
            let cg = CUBE_LEVELS[gi];
            let dg = (g as i32) - (cg as i32);
            let dg2 = (dg * dg) as u32;
            let mut bi: usize = 0;
            while bi < 6 {
                let cb = CUBE_LEVELS[bi];
                let db = (b as i32) - (cb as i32);
                let dist = dr2 + dg2 + ((db * db) as u32);
                if dist < best_dist {
                    best_dist = dist;
                    best_idx = (16 + 36 * ri + 6 * gi + bi) as u8;
                }
                bi += 1;
            }
            gi += 1;
        }
        ri += 1;
    }

    let mut i: u8 = 0;
    while i < 24 {
        let gray = 8 + 10 * i;
        let dr = (r as i32) - (gray as i32);
        let dg = (g as i32) - (gray as i32);
        let db = (b as i32) - (gray as i32);
        let dist = (dr * dr + dg * dg + db * db) as u32;
        if dist < best_dist {
            best_dist = dist;
            best_idx = 232 + i;
        }
        i += 1;
    }

    best_idx
}

/// Downgrades a `ratatui::style::Color` to match `cap`.
pub const fn downgrade_color(color: Color, cap: ColorCapability) -> Color {
    match (cap, color) {
        (ColorCapability::TrueColor, c) => c,
        (ColorCapability::Color256, Color::Rgb(r, g, b)) => {
            Color::Indexed(rgb_to_xterm256(r, g, b))
        }
        (ColorCapability::Color256, c) => c,
        (ColorCapability::Basic16, Color::Rgb(_, _, _) | Color::Indexed(_)) => Color::Reset,
        (ColorCapability::Basic16, c) => c,
    }
}

/// Visual palette for `hogman vt100`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Theme {
    pub color_enabled: bool,
    pub bg: Color,
    pub fg: Color,
    pub fg_dim: Color,
    pub fg_bright: Color,
    pub ok: Color,
    pub warn: Color,
    pub err: Color,
    pub border: Color,
    pub border_focus: Color,
    pub banner_bg: Color,
}

impl Theme {
    /// DEC VT100 amber phosphor (`#f5b82e` on `#0b0c10`).
    pub const fn amber() -> Self {
        Self {
            color_enabled: true,
            bg: Color::Rgb(11, 12, 16),
            fg: Color::Rgb(245, 184, 46),
            fg_dim: Color::Rgb(166, 124, 34),
            fg_bright: Color::Rgb(255, 214, 110),
            ok: Color::Rgb(94, 212, 134),
            warn: Color::Rgb(255, 159, 64),
            err: Color::Rgb(240, 102, 92),
            border: Color::Rgb(108, 82, 26),
            border_focus: Color::Rgb(245, 184, 46),
            banner_bg: Color::Rgb(34, 26, 10),
        }
    }

    /// Classic P31/P39 green phosphor CRT (`#4af674` on `#080f0a`).
    pub const fn green() -> Self {
        Self {
            color_enabled: true,
            bg: Color::Rgb(8, 15, 10),
            fg: Color::Rgb(74, 246, 116),
            fg_dim: Color::Rgb(46, 148, 72),
            fg_bright: Color::Rgb(160, 255, 184),
            ok: Color::Rgb(120, 255, 150),
            warn: Color::Rgb(245, 200, 72),
            err: Color::Rgb(245, 102, 96),
            border: Color::Rgb(32, 98, 50),
            border_focus: Color::Rgb(74, 246, 116),
            banner_bg: Color::Rgb(14, 42, 22),
        }
    }

    /// Classic P4 paper-white phosphor CRT (`#e2e8f0` on `#0c0e12`).
    pub const fn white() -> Self {
        Self {
            color_enabled: true,
            bg: Color::Rgb(12, 14, 18),
            fg: Color::Rgb(226, 232, 240),
            fg_dim: Color::Rgb(138, 148, 166),
            fg_bright: Color::Rgb(255, 255, 255),
            ok: Color::Rgb(94, 212, 134),
            warn: Color::Rgb(255, 184, 77),
            err: Color::Rgb(240, 102, 92),
            border: Color::Rgb(86, 94, 110),
            border_focus: Color::Rgb(226, 232, 240),
            banner_bg: Color::Rgb(36, 42, 54),
        }
    }

    /// Terminal-native palette using default foreground/background (`Color::Reset`), ANSI semantic
    /// accents (`Green`/`Yellow`/`Red`), and `Modifier::REVERSED`/`Modifier::UNDERLINED` across
    /// all highlight helpers so selections remain visible on any light or dark terminal.
    pub const fn terminal() -> Self {
        Self {
            color_enabled: true,
            bg: Color::Reset,
            fg: Color::Reset,
            fg_dim: Color::Reset,
            fg_bright: Color::Reset,
            ok: Color::Green,
            warn: Color::Yellow,
            err: Color::Red,
            border: Color::Reset,
            border_focus: Color::Reset,
            banner_bg: Color::Reset,
        }
    }

    /// Strict monochrome `Modifier`-only theme used when `NO_COLOR` is set non-empty.
    pub const fn monochrome() -> Self {
        Self {
            color_enabled: false,
            bg: Color::Reset,
            fg: Color::Reset,
            fg_dim: Color::Reset,
            fg_bright: Color::Reset,
            ok: Color::Reset,
            warn: Color::Reset,
            err: Color::Reset,
            border: Color::Reset,
            border_focus: Color::Reset,
            banner_bg: Color::Reset,
        }
    }

    /// Returns the palette for a configured [`Vt100ThemePreset`] (ignoring `NO_COLOR`).
    pub const fn from_preset(preset: Vt100ThemePreset) -> Self {
        match preset {
            Vt100ThemePreset::Amber => Self::amber(),
            Vt100ThemePreset::Green => Self::green(),
            Vt100ThemePreset::White => Self::white(),
            Vt100ThemePreset::Terminal => Self::terminal(),
        }
    }

    /// Returns the palette for `preset` downgraded to match `cap`:
    /// - [`ColorCapability::TrueColor`]: returns `preset` verbatim (`Color::Rgb` intact).
    /// - [`ColorCapability::Color256`]: converts every `Color::Rgb` field to
    ///   `Color::Indexed(rgb_to_xterm256(r, g, b))` while preserving `Color::Reset` and ANSI
    ///   semantic colors unchanged.
    /// - [`ColorCapability::Basic16`]: returns [`Theme::terminal`] (zero `Color::Rgb`, zero
    ///   `Color::Indexed`).
    pub const fn for_capability(preset: Vt100ThemePreset, cap: ColorCapability) -> Self {
        match cap {
            ColorCapability::TrueColor => Self::from_preset(preset),
            ColorCapability::Color256 => {
                let base = Self::from_preset(preset);
                Self {
                    color_enabled: base.color_enabled,
                    bg: downgrade_color(base.bg, ColorCapability::Color256),
                    fg: downgrade_color(base.fg, ColorCapability::Color256),
                    fg_dim: downgrade_color(base.fg_dim, ColorCapability::Color256),
                    fg_bright: downgrade_color(base.fg_bright, ColorCapability::Color256),
                    ok: downgrade_color(base.ok, ColorCapability::Color256),
                    warn: downgrade_color(base.warn, ColorCapability::Color256),
                    err: downgrade_color(base.err, ColorCapability::Color256),
                    border: downgrade_color(base.border, ColorCapability::Color256),
                    border_focus: downgrade_color(base.border_focus, ColorCapability::Color256),
                    banner_bg: downgrade_color(base.banner_bg, ColorCapability::Color256),
                }
            }
            ColorCapability::Basic16 => Self::terminal(),
        }
    }

    /// Deterministic selector enforcing `NO_COLOR` precedence over any [`Vt100ThemePreset`].
    pub const fn from_preset_with_no_color(preset: Vt100ThemePreset, no_color: bool) -> Self {
        Self::from_preset_with_no_color_and_capability(preset, no_color, ColorCapability::TrueColor)
    }

    /// Deterministic selector enforcing `NO_COLOR` precedence over both [`Vt100ThemePreset`] and
    /// [`ColorCapability`].
    pub const fn from_preset_with_no_color_and_capability(
        preset: Vt100ThemePreset,
        no_color: bool,
        cap: ColorCapability,
    ) -> Self {
        if no_color {
            Self::monochrome()
        } else {
            Self::for_capability(preset, cap)
        }
    }

    /// Selects [`Theme::monochrome`] when `NO_COLOR` is set to a non-empty value (per
    /// no-color.org), otherwise returns [`Theme::for_capability`] using
    /// [`detect_color_capability`].
    pub fn from_preset_and_env(preset: Vt100ThemePreset) -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        let cap = detect_color_capability();
        Self::from_preset_with_no_color_and_capability(preset, no_color, cap)
    }

    /// Selects [`Theme::monochrome`] when `NO_COLOR` is set to a non-empty value (per
    /// no-color.org), otherwise [`Vt100ThemePreset::Amber`] downgraded to
    /// [`detect_color_capability`].
    pub fn from_env() -> Self {
        Self::from_preset_and_env(Vt100ThemePreset::Amber)
    }

    /// Returns `true` when this theme relies on `Modifier::REVERSED` / `Modifier::UNDERLINED`
    /// rather than custom surface background fills (`monochrome` and `terminal`).
    const fn uses_modifier_highlights(self) -> bool {
        !self.color_enabled
            || matches!(self.bg, Color::Reset)
            || matches!(self.banner_bg, Color::Reset)
    }

    /// Returns `true` when this theme paints explicit surface backgrounds (phosphor themes in
    /// TrueColor or xterm-256 mode).
    pub const fn has_surface_bg(self) -> bool {
        !self.uses_modifier_highlights()
    }

    /// Default foreground/background style.
    pub const fn base(self) -> Style {
        Style::new().fg(self.fg).bg(self.bg)
    }

    /// Dimmed secondary text style.
    pub const fn dim(self) -> Style {
        if !self.color_enabled {
            Style::new().add_modifier(Modifier::DIM)
        } else if matches!(self.fg_dim, Color::Reset) {
            Style::new()
                .fg(Color::Reset)
                .bg(self.bg)
                .add_modifier(Modifier::DIM)
        } else {
            Style::new().fg(self.fg_dim).bg(self.bg)
        }
    }

    /// Bright highlighted text style.
    pub const fn bright(self) -> Style {
        if self.color_enabled {
            Style::new()
                .fg(self.fg_bright)
                .bg(self.bg)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::new().add_modifier(Modifier::BOLD)
        }
    }

    /// Pane title style.
    pub const fn title(self) -> Style {
        if self.color_enabled {
            Style::new()
                .fg(self.fg_bright)
                .bg(self.bg)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::new().add_modifier(Modifier::BOLD)
        }
    }

    /// Inverted status-bar / key highlight style.
    pub const fn bar(self) -> Style {
        if !self.color_enabled {
            Style::new().add_modifier(Modifier::REVERSED)
        } else if self.uses_modifier_highlights() {
            Style::new()
                .fg(self.fg)
                .bg(self.bg)
                .add_modifier(Modifier::REVERSED)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::new()
                .fg(self.bg)
                .bg(self.fg)
                .add_modifier(Modifier::BOLD)
        }
    }

    /// Banner background style (used for active door / SAS prompt).
    pub const fn banner(self) -> Style {
        if !self.color_enabled {
            Style::new()
                .add_modifier(Modifier::BOLD)
                .add_modifier(Modifier::REVERSED)
        } else if self.uses_modifier_highlights() {
            Style::new()
                .fg(self.fg)
                .bg(self.bg)
                .add_modifier(Modifier::BOLD)
                .add_modifier(Modifier::REVERSED)
        } else {
            Style::new()
                .fg(self.fg_bright)
                .bg(self.banner_bg)
                .add_modifier(Modifier::BOLD)
        }
    }

    /// Active modal text-input highlight style.
    pub const fn input_active(self) -> Style {
        if self.has_surface_bg() {
            Style::new().fg(self.fg_bright).bg(self.banner_bg)
        } else {
            self.banner()
        }
    }

    /// Positive/healthy status style.
    pub const fn ok(self) -> Style {
        if self.color_enabled {
            Style::new().fg(self.ok).bg(self.bg)
        } else {
            Style::new().add_modifier(Modifier::BOLD)
        }
    }

    /// Bold positive badge style (`OK  ` gutter badge).
    pub const fn badge_ok(self) -> Style {
        if self.color_enabled {
            Style::new()
                .fg(self.ok)
                .bg(self.bg)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::new().add_modifier(Modifier::BOLD)
        }
    }

    /// Warning/pending badge & header style (bold).
    pub const fn warn(self) -> Style {
        if self.color_enabled {
            Style::new()
                .fg(self.warn)
                .bg(self.bg)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::new().add_modifier(Modifier::BOLD)
        }
    }

    /// Normal-weight warning body text style (no `BOLD`).
    pub const fn warn_text(self) -> Style {
        if self.color_enabled {
            Style::new().fg(self.warn).bg(self.bg)
        } else {
            Style::new()
        }
    }

    /// Error/revoked/quarantined badge & header style (bold; reversed in `NO_COLOR`).
    pub const fn err(self) -> Style {
        if self.color_enabled {
            Style::new()
                .fg(self.err)
                .bg(self.bg)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::new()
                .add_modifier(Modifier::BOLD)
                .add_modifier(Modifier::REVERSED)
        }
    }

    /// Normal-weight error body text style (no `BOLD`, no `REVERSED`).
    pub const fn err_text(self) -> Style {
        if self.color_enabled {
            Style::new().fg(self.err).bg(self.bg)
        } else {
            Style::new().add_modifier(Modifier::UNDERLINED)
        }
    }

    /// Default pane border style.
    pub const fn border(self) -> Style {
        if !self.color_enabled {
            Style::new().add_modifier(Modifier::DIM)
        } else if matches!(self.border, Color::Reset) {
            Style::new()
                .fg(Color::Reset)
                .bg(self.bg)
                .add_modifier(Modifier::DIM)
        } else {
            Style::new().fg(self.border).bg(self.bg)
        }
    }

    /// Focused/active pane border style.
    pub const fn border_focus(self) -> Style {
        if !self.color_enabled {
            Style::new().add_modifier(Modifier::BOLD)
        } else if matches!(self.border_focus, Color::Reset) {
            Style::new()
                .fg(Color::Reset)
                .bg(self.bg)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::new().fg(self.border_focus).bg(self.bg)
        }
    }

    /// Selected row style inside an unfocused/inactive pane.
    pub const fn selected_inactive(&self) -> Style {
        if self.uses_modifier_highlights() {
            Style::new()
                .fg(Color::Reset)
                .bg(Color::Reset)
                .add_modifier(Modifier::UNDERLINED)
        } else {
            Style::new().fg(self.fg_bright).bg(self.banner_bg)
        }
    }

    /// Applies the inactive-panel selection background (phosphor themes) or underline (`terminal` /
    /// `NO_COLOR`) onto `base` while preserving its semantic foreground color and modifiers.
    pub const fn on_selected_inactive(self, base: Style) -> Style {
        if self.uses_modifier_highlights() {
            base.add_modifier(Modifier::UNDERLINED)
        } else {
            base.bg(self.banner_bg)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selected_inactive_styles_amber_and_monochrome() {
        let amber = Theme::amber();
        let amber_style = amber.selected_inactive();
        assert_eq!(amber_style.fg, Some(amber.fg_bright));
        assert_eq!(amber_style.bg, Some(amber.banner_bg));
        assert_eq!(amber_style.add_modifier, Modifier::empty());

        let mono = Theme::monochrome();
        let mono_style = mono.selected_inactive();
        assert_eq!(mono_style.fg, Some(Color::Reset));
        assert_eq!(mono_style.bg, Some(Color::Reset));
        assert!(mono_style.add_modifier.contains(Modifier::UNDERLINED));
        assert!(!matches!(mono_style.fg, Some(Color::Rgb(..))));
        assert!(!matches!(mono_style.bg, Some(Color::Rgb(..))));
    }

    #[test]
    fn body_and_inactive_overlay_styles_respect_weight_and_no_color() {
        let amber = Theme::amber();
        assert_eq!(amber.warn_text().fg, Some(amber.warn));
        assert!(!amber.warn_text().add_modifier.contains(Modifier::BOLD));
        assert_eq!(amber.err_text().fg, Some(amber.err));
        assert!(!amber.err_text().add_modifier.contains(Modifier::BOLD));
        assert!(!amber.err_text().add_modifier.contains(Modifier::REVERSED));
        assert!(amber.badge_ok().add_modifier.contains(Modifier::BOLD));
        assert_eq!(amber.badge_ok().fg, Some(amber.ok));

        let overlaid = amber.on_selected_inactive(amber.ok());
        assert_eq!(overlaid.fg, Some(amber.ok));
        assert_eq!(overlaid.bg, Some(amber.banner_bg));

        let mono = Theme::monochrome();
        for st in [
            mono.warn_text(),
            mono.err_text(),
            mono.badge_ok(),
            mono.on_selected_inactive(mono.warn()),
        ] {
            assert!(!matches!(st.fg, Some(Color::Rgb(..))));
            assert!(!matches!(st.bg, Some(Color::Rgb(..))));
        }
        assert!(!mono.warn_text().add_modifier.contains(Modifier::BOLD));
        assert!(!mono.err_text().add_modifier.contains(Modifier::BOLD));
        assert!(!mono.err_text().add_modifier.contains(Modifier::REVERSED));
        assert!(mono.badge_ok().add_modifier.contains(Modifier::BOLD));
        assert!(
            mono.on_selected_inactive(mono.dim())
                .add_modifier
                .contains(Modifier::UNDERLINED)
        );
    }

    #[test]
    fn all_four_presets_and_terminal_highlight_helpers_and_no_color_override() {
        let amber = Theme::from_preset(Vt100ThemePreset::Amber);
        let green = Theme::from_preset(Vt100ThemePreset::Green);
        let white = Theme::from_preset(Vt100ThemePreset::White);
        let terminal = Theme::from_preset(Vt100ThemePreset::Terminal);

        // Distinct phosphor palettes.
        assert_ne!(amber.fg, green.fg);
        assert_ne!(amber.fg, white.fg);
        assert_ne!(green.fg, white.fg);
        for phosphor in [amber, green, white] {
            assert!(phosphor.color_enabled);
            assert!(phosphor.has_surface_bg());
            assert!(matches!(phosphor.bg, Color::Rgb(..)));
            assert!(matches!(phosphor.fg, Color::Rgb(..)));
            assert_eq!(phosphor.bar().bg, Some(phosphor.fg));
            assert_eq!(phosphor.banner().bg, Some(phosphor.banner_bg));
            assert_eq!(phosphor.selected_inactive().bg, Some(phosphor.banner_bg));
            assert_eq!(
                phosphor.on_selected_inactive(phosphor.ok()).bg,
                Some(phosphor.banner_bg)
            );
        }

        // Terminal preset: Reset fg/bg, zero Color::Rgb, and REVERSED/UNDERLINED across all 4
        // highlight helpers so selections stay visible on any terminal background.
        assert!(terminal.color_enabled);
        assert!(!terminal.has_surface_bg());
        assert_eq!(terminal.bg, Color::Reset);
        assert_eq!(terminal.fg, Color::Reset);
        assert_eq!(terminal.banner_bg, Color::Reset);
        for st in [
            terminal.base(),
            terminal.dim(),
            terminal.bright(),
            terminal.title(),
            terminal.bar(),
            terminal.banner(),
            terminal.input_active(),
            terminal.ok(),
            terminal.badge_ok(),
            terminal.warn(),
            terminal.warn_text(),
            terminal.err(),
            terminal.err_text(),
            terminal.border(),
            terminal.border_focus(),
            terminal.selected_inactive(),
            terminal.on_selected_inactive(terminal.ok()),
        ] {
            assert!(!matches!(st.fg, Some(Color::Rgb(..))));
            assert!(!matches!(st.bg, Some(Color::Rgb(..))));
        }
        assert!(terminal.bar().add_modifier.contains(Modifier::REVERSED));
        assert!(terminal.banner().add_modifier.contains(Modifier::REVERSED));
        assert!(
            terminal
                .selected_inactive()
                .add_modifier
                .contains(Modifier::UNDERLINED)
        );
        let term_overlaid = terminal.on_selected_inactive(terminal.ok());
        assert_eq!(term_overlaid.fg, Some(Color::Green));
        assert!(term_overlaid.add_modifier.contains(Modifier::UNDERLINED));
        assert!(
            terminal
                .input_active()
                .add_modifier
                .contains(Modifier::REVERSED)
        );

        // NO_COLOR=1 ALWAYS overrides every preset to monochrome.
        for preset in [
            Vt100ThemePreset::Amber,
            Vt100ThemePreset::Green,
            Vt100ThemePreset::White,
            Vt100ThemePreset::Terminal,
        ] {
            assert_eq!(
                Theme::from_preset_with_no_color(preset, true),
                Theme::monochrome()
            );
            assert_eq!(
                Theme::from_preset_with_no_color(preset, false),
                Theme::from_preset(preset)
            );
        }
    }

    #[test]
    fn detect_color_capability_matrix_preserves_macos26_and_downgrades_pre_macos26_apple_terminal()
    {
        // Pre-macOS 26 Apple Terminal.app: TERM_PROGRAM=Apple_Terminal, COLORTERM unset,
        // TERM=xterm-256color -> Color256 (zero 24-bit SGR bleed).
        assert_eq!(
            detect_color_capability_from(
                None,
                Some("Apple_Terminal"),
                None,
                Some("xterm-256color")
            ),
            ColorCapability::Color256
        );

        // macOS 26+ Apple Terminal.app: COLORTERM=truecolor keeps full 24-bit TrueColor!
        assert_eq!(
            detect_color_capability_from(
                Some("truecolor"),
                Some("Apple_Terminal"),
                None,
                Some("xterm-256color")
            ),
            ColorCapability::TrueColor
        );
        assert_eq!(
            detect_color_capability_from(
                Some(" 24BIT "),
                Some("Apple_Terminal"),
                None,
                Some("xterm-256color")
            ),
            ColorCapability::TrueColor
        );

        // Basic16 terminals: vt100, plain xterm, dumb, unset.
        for term in [Some("vt100"), Some("xterm"), Some("dumb"), None] {
            assert_eq!(
                detect_color_capability_from(None, None, None, term),
                ColorCapability::Basic16,
                "term={term:?} should downgrade to Basic16"
            );
            assert_eq!(
                detect_color_capability_from(None, Some("Apple_Terminal"), None, term),
                ColorCapability::Basic16,
                "Apple_Terminal with term={term:?} and no COLORTERM should downgrade to Basic16"
            );
        }

        // Windows Terminal WT_SESSION non-empty -> TrueColor; blank/whitespace ignored.
        assert_eq!(
            detect_color_capability_from(None, None, Some("abc-123"), Some("xterm")),
            ColorCapability::TrueColor
        );
        assert_eq!(
            detect_color_capability_from(None, None, Some("   "), Some("xterm-256color")),
            ColorCapability::Color256
        );

        // Explicit always-TrueColor emulator allowlist.
        for prog in [
            "iTerm.app",
            "WezTerm",
            "ghostty",
            "vscode",
            "Alacritty",
            "kitty",
            "Hyper",
            "WarpTerminal",
        ] {
            assert_eq!(
                detect_color_capability_from(None, Some(prog), None, Some("xterm")),
                ColorCapability::TrueColor,
                "TERM_PROGRAM={prog} should be TrueColor"
            );
        }

        // Generic 256-color terminals (e.g. screen-256color, tmux-256color, xterm-256color).
        for term in ["xterm-256color", "tmux-256color", "SCREEN-256COLOR"] {
            assert_eq!(
                detect_color_capability_from(None, None, None, Some(term)),
                ColorCapability::Color256
            );
        }
    }

    #[test]
    fn rgb_to_xterm256_exact_cube_gray_and_amber_mappings() {
        // Exact cube corners.
        assert_eq!(rgb_to_xterm256(0, 0, 0), 16);
        assert_eq!(rgb_to_xterm256(255, 255, 255), 231);
        assert_eq!(rgb_to_xterm256(255, 0, 0), 196);
        assert_eq!(rgb_to_xterm256(0, 255, 0), 46);
        assert_eq!(rgb_to_xterm256(0, 0, 255), 21);

        // Exact grayscale ramp entries (`8 + 10 * i`, indices `232..=255`).
        assert_eq!(rgb_to_xterm256(8, 8, 8), 232);
        assert_eq!(rgb_to_xterm256(128, 128, 128), 244);
        assert_eq!(rgb_to_xterm256(238, 238, 238), 255);

        // VT100 amber phosphor primary foreground `#f5b82e` -> xterm-256 index 214.
        assert_eq!(rgb_to_xterm256(245, 184, 46), 214);
        // VT100 dark CRT background `(11, 12, 16)` -> dark grayscale 232.
        assert_eq!(rgb_to_xterm256(11, 12, 16), 232);
    }

    #[test]
    fn theme_for_capability_downgrades_every_field_for_color256_and_basic16_and_respects_no_color()
    {
        let all_presets = [
            Vt100ThemePreset::Amber,
            Vt100ThemePreset::Green,
            Vt100ThemePreset::White,
            Vt100ThemePreset::Terminal,
        ];
        let theme_fields = |t: Theme| -> [Color; 10] {
            [
                t.bg,
                t.fg,
                t.fg_dim,
                t.fg_bright,
                t.ok,
                t.warn,
                t.err,
                t.border,
                t.border_focus,
                t.banner_bg,
            ]
        };

        // 1. Color256: zero Color::Rgb across every field and style helper on all 4 presets.
        for preset in all_presets {
            let th = Theme::for_capability(preset, ColorCapability::Color256);
            for c in theme_fields(th) {
                assert!(
                    !matches!(c, Color::Rgb(..)),
                    "preset {preset:?} Color256 leaked Rgb field: {c:?}"
                );
            }
            for st in [
                th.base(),
                th.dim(),
                th.bright(),
                th.title(),
                th.bar(),
                th.banner(),
                th.input_active(),
                th.ok(),
                th.badge_ok(),
                th.warn(),
                th.warn_text(),
                th.err(),
                th.err_text(),
                th.border(),
                th.border_focus(),
                th.selected_inactive(),
                th.on_selected_inactive(th.ok()),
            ] {
                assert!(!matches!(st.fg, Some(Color::Rgb(..))));
                assert!(!matches!(st.bg, Some(Color::Rgb(..))));
            }
        }

        // Amber in Color256 maps cleanly to indexed amber/dark-bg values and keeps surface fills.
        let amber_256 = Theme::for_capability(Vt100ThemePreset::Amber, ColorCapability::Color256);
        assert!(amber_256.has_surface_bg());
        assert_eq!(amber_256.fg, Color::Indexed(214));
        assert_eq!(amber_256.bg, Color::Indexed(232));
        assert_ne!(amber_256.bg, amber_256.banner_bg);
        assert!(matches!(amber_256.banner_bg, Color::Indexed(_)));
        // Terminal in Color256 stays identical to Theme::terminal().
        assert_eq!(
            Theme::for_capability(Vt100ThemePreset::Terminal, ColorCapability::Color256),
            Theme::terminal()
        );

        // 2. Basic16: every preset downgrades to Theme::terminal() (zero Rgb, zero Indexed).
        for preset in all_presets {
            let th = Theme::for_capability(preset, ColorCapability::Basic16);
            assert_eq!(th, Theme::terminal());
            for c in theme_fields(th) {
                assert!(!matches!(c, Color::Rgb(..) | Color::Indexed(..)));
            }
        }

        // 3. TrueColor: preserves RGB presets verbatim.
        for preset in all_presets {
            assert_eq!(
                Theme::for_capability(preset, ColorCapability::TrueColor),
                Theme::from_preset(preset)
            );
        }

        // 4. NO_COLOR always overrides every capability and preset to Theme::monochrome().
        for preset in all_presets {
            for cap in [
                ColorCapability::TrueColor,
                ColorCapability::Color256,
                ColorCapability::Basic16,
            ] {
                assert_eq!(
                    Theme::from_preset_with_no_color_and_capability(preset, true, cap),
                    Theme::monochrome()
                );
                assert_eq!(
                    Theme::from_preset_with_no_color_and_capability(preset, false, cap),
                    Theme::for_capability(preset, cap)
                );
            }
        }
    }
}
