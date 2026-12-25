//! DEC VT100 phosphor color themes (`amber`, `green`, `white`), terminal-native palette
//! (`terminal`), and strict `NO_COLOR` monochrome fallback.

use ratatui::style::{Color, Modifier, Style};

use super::config::Vt100ThemePreset;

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

    /// Deterministic selector enforcing `NO_COLOR` precedence over any [`Vt100ThemePreset`].
    pub const fn from_preset_with_no_color(preset: Vt100ThemePreset, no_color: bool) -> Self {
        if no_color {
            Self::monochrome()
        } else {
            Self::from_preset(preset)
        }
    }

    /// Selects [`Theme::monochrome`] when `NO_COLOR` is set to a non-empty value (per
    /// no-color.org), otherwise returns [`Theme::from_preset`].
    pub fn from_preset_and_env(preset: Vt100ThemePreset) -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        Self::from_preset_with_no_color(preset, no_color)
    }

    /// Selects [`Theme::monochrome`] when `NO_COLOR` is set to a non-empty value (per
    /// no-color.org), otherwise [`Theme::amber`].
    pub fn from_env() -> Self {
        Self::from_preset_and_env(Vt100ThemePreset::Amber)
    }

    /// Returns `true` when this theme relies on `Modifier::REVERSED` / `Modifier::UNDERLINED`
    /// rather than custom RGB background fills (`monochrome` and `terminal`).
    const fn uses_modifier_highlights(self) -> bool {
        !self.color_enabled
            || matches!(self.bg, Color::Reset)
            || matches!(self.banner_bg, Color::Reset)
    }

    /// Returns `true` when this theme paints explicit RGB surface backgrounds (phosphor themes).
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
}
