use ratatui::{
    layout::{Constraint, Rect},
    style::Style,
    widgets::{Block, Borders, Cell, Row as TuiRow, Table, TableState},
    Frame,
};

use crate::tui::app::App;

pub fn draw(f: &mut Frame<'_>, area: Rect, app: &App) {
    let theme = &app.theme;
    let rules = app.engine.snapshot();

    let header = TuiRow::new(vec![
        Cell::from("#"),
        Cell::from("SCOPE"),
        Cell::from("KIND"),
        Cell::from("TARGET"),
        Cell::from("VALUE"),
        Cell::from("ACTIVE"),
        Cell::from("ENFORCED"),
        Cell::from("NOTE"),
    ])
    .style(theme.header())
    .height(1);

    let body: Vec<TuiRow> = rules
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let enforced = if r.target.kernel_enforceable() {
                "ebpf"
            } else {
                "userspace"
            };
            let style = if r.active {
                Style::default().fg(theme.fg)
            } else {
                theme.subtle()
            };
            TuiRow::new(vec![
                Cell::from((i + 1).to_string()),
                Cell::from(r.scope.as_str()),
                Cell::from(r.kind.as_str()),
                Cell::from(r.target.display_kind()),
                Cell::from(r.target.display_value()),
                Cell::from(if r.active { "yes" } else { "no" }),
                Cell::from(enforced),
                Cell::from(r.note.clone().unwrap_or_default()),
            ])
            .style(style)
        })
        .collect();

    let widths = [
        Constraint::Length(3),
        Constraint::Length(11),
        Constraint::Length(6),
        Constraint::Length(9),
        Constraint::Length(28),
        Constraint::Length(7),
        Constraint::Length(10),
        Constraint::Min(10),
    ];
    let table = Table::new(body, widths)
        .header(header)
        .highlight_style(theme.selected())
        .highlight_symbol("▶ ")
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.dim))
                .title(" Rules · Enter toggles active, d deletes "),
        );

    let mut state = TableState::default();
    if !rules.is_empty() {
        state.select(Some(app.rules_selected.min(rules.len() - 1)));
    }
    f.render_stateful_widget(table, area, &mut state);
}
