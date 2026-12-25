//! DEC VT100 amber phosphor color theme and `NO_COLOR` monochrome fallback.

use ratatui::style::{Color, Modifier, Style};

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

    /// Selects [`Theme::monochrome`] when `NO_COLOR` is set to a non-empty value (per
    /// no-color.org), otherwise [`Theme::amber`].
    pub fn from_env() -> Self {
        if std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
            Self::monochrome()
        } else {
            Self::amber()
        }
    }

    /// Default foreground/background style.
    pub const fn base(self) -> Style {
        Style::new().fg(self.fg).bg(self.bg)
    }

    /// Dimmed secondary text style.
    pub const fn dim(self) -> Style {
        if self.color_enabled {
            Style::new().fg(self.fg_dim).bg(self.bg)
        } else {
            Style::new().add_modifier(Modifier::DIM)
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
        if self.color_enabled {
            Style::new()
                .fg(self.bg)
                .bg(self.fg)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::new().add_modifier(Modifier::REVERSED)
        }
    }

    /// Banner background style (used for active door / SAS prompt).
    pub const fn banner(self) -> Style {
        if self.color_enabled {
            Style::new()
                .fg(self.fg_bright)
                .bg(self.banner_bg)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::new()
                .add_modifier(Modifier::BOLD)
                .add_modifier(Modifier::REVERSED)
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
        if self.color_enabled {
            Style::new().fg(self.border).bg(self.bg)
        } else {
            Style::new().add_modifier(Modifier::DIM)
        }
    }

    /// Focused/active pane border style.
    pub const fn border_focus(self) -> Style {
        if self.color_enabled {
            Style::new().fg(self.border_focus).bg(self.bg)
        } else {
            Style::new().add_modifier(Modifier::BOLD)
        }
    }

    /// Selected row style inside an unfocused/inactive pane.
    pub const fn selected_inactive(&self) -> Style {
        if !self.color_enabled {
            Style::new()
                .fg(Color::Reset)
                .bg(Color::Reset)
                .add_modifier(Modifier::UNDERLINED)
        } else {
            Style::new().fg(self.fg_bright).bg(self.banner_bg)
        }
    }

    /// Applies the inactive-panel selection background (amber mode) or underline (`NO_COLOR`)
    /// onto `base` while preserving its semantic foreground color and modifiers.
    pub const fn on_selected_inactive(self, base: Style) -> Style {
        if self.color_enabled {
            base.bg(self.banner_bg)
        } else {
            base.add_modifier(Modifier::UNDERLINED)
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
}
