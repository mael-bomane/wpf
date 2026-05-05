use ratatui::{
    layout::Rect,
    style::Style,
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph, Wrap},
    Frame,
};

use crate::tui::app::App;

pub fn draw(f: &mut Frame<'_>, area: Rect, app: &App) {
    let t = &app.theme;
    let cfg = &app.cfg;
    let lines = vec![
        Line::from(Span::styled("Runtime configuration", t.title())),
        Line::raw(""),
        Line::from(vec![
            Span::styled("  db_path       ", t.subtle()),
            Span::raw(cfg.db_path.display().to_string()),
        ]),
        Line::from(vec![
            Span::styled("  cgroup_path   ", t.subtle()),
            Span::raw(cfg.cgroup_path.display().to_string()),
        ]),
        Line::from(vec![
            Span::styled("  tick_ms       ", t.subtle()),
            Span::raw(cfg.tick_ms.to_string()),
        ]),
        Line::from(vec![
            Span::styled("  live_capacity ", t.subtle()),
            Span::raw(cfg.live_capacity.to_string()),
        ]),
        Line::from(vec![
            Span::styled("  dns_enabled   ", t.subtle()),
            Span::raw(cfg.dns_enabled.to_string()),
        ]),
        Line::raw(""),
        Line::from(Span::styled(
            "Edit the TOML config file and restart to apply.",
            t.subtle(),
        )),
    ];
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(t.dim))
        .title(" Settings ");
    f.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: false }),
        area,
    );
}
