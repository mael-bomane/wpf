//! Colour palette. Picked to degrade cleanly on 8-color terminals while
//! looking nice on truecolor.

use ratatui::style::{Color, Modifier, Style};

pub struct Theme {
    pub accent: Color,
    pub dim: Color,
    pub fg: Color,
    pub bg: Color,
    pub bg_alt: Color,
    pub ok: Color,
    pub warn: Color,
    pub err: Color,
    pub selection: Color,
}

impl Theme {
    pub fn new(accent_ix: u8) -> Self {
        let accent = match accent_ix {
            1 => Color::Red,
            2 => Color::Green,
            3 => Color::Yellow,
            4 => Color::Blue,
            5 => Color::Magenta,
            6 => Color::Cyan,
            _ => Color::Indexed(39), // teal
        };
        Self {
            accent,
            dim: Color::Indexed(244),
            fg: Color::Indexed(252),
            bg: Color::Reset,
            bg_alt: Color::Indexed(236),
            ok: Color::Green,
            warn: Color::Yellow,
            err: Color::Red,
            selection: Color::Indexed(238),
        }
    }

    pub fn header(&self) -> Style {
        Style::default().fg(self.bg).bg(self.accent).add_modifier(Modifier::BOLD)
    }
    pub fn footer(&self) -> Style {
        Style::default().fg(self.dim)
    }
    pub fn title(&self) -> Style {
        Style::default().fg(self.accent).add_modifier(Modifier::BOLD)
    }
    pub fn subtle(&self) -> Style {
        Style::default().fg(self.dim)
    }
    pub fn selected(&self) -> Style {
        Style::default().bg(self.selection).add_modifier(Modifier::BOLD)
    }
    pub fn blocked(&self) -> Style {
        Style::default().fg(self.err).add_modifier(Modifier::BOLD)
    }
    pub fn suspicious(&self) -> Style {
        Style::default().fg(self.warn)
    }
    pub fn ok(&self) -> Style {
        Style::default().fg(self.ok)
    }
    pub fn dim_text(&self) -> Style {
        Style::default().fg(self.dim)
    }
}
