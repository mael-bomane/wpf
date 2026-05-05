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
    let rows: &[(&str, &str)] = &[
        ("q / Ctrl-C", "quit"),
        ("Tab / Shift-Tab", "cycle tabs"),
        ("1..5", "jump to tab"),
        ("j / k · ↓ ↑", "move selection"),
        ("g / G", "first / last"),
        ("PageUp / PageDown", "scroll"),
        ("/", "search filter (Esc to clear)"),
        ("s", "cycle sort column"),
        ("r", "reverse sort order"),
        ("Space", "mark/unmark row"),
        ("b", "block selected — opens modal"),
        ("u", "unblock selected"),
        ("p", "propose rules from repeat offenders (History tab)"),
        ("d", "delete selected rule (Rules tab)"),
        ("Enter", "toggle rule active (Rules tab)"),
        ("?", "show this help"),
    ];
    let mut lines = vec![Line::from(Span::styled(
        "Keyboard shortcuts",
        t.title(),
    ))];
    lines.push(Line::raw(""));
    for (k, v) in rows {
        lines.push(Line::from(vec![
            Span::styled(format!("  {:<18}", k), Style::default().fg(t.accent)),
            Span::raw(*v),
        ]));
    }
    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(
        "Colours:",
        t.title(),
    )));
    lines.push(Line::from(vec![
        Span::styled("  red bold ", t.blocked()),
        Span::raw("= matches an active rule"),
    ]));
    lines.push(Line::from(vec![
        Span::styled("  yellow   ", t.suspicious()),
        Span::raw("= suspicious low/non-standard port"),
    ]));
    lines.push(Line::from(vec![
        Span::styled("  ★        ", t.title()),
        Span::raw("= marked for rule review"),
    ]));

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(t.dim))
        .title(" Help ");
    f.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: false }),
        area,
    );
}
