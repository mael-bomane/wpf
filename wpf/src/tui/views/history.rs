use ratatui::{
    layout::{Constraint, Rect},
    style::Style,
    widgets::{Block, Borders, Cell, Row as TuiRow, Table, TableState},
    Frame,
};

use crate::tui::app::App;

pub fn draw(f: &mut Frame<'_>, area: Rect, app: &App) {
    let theme = &app.theme;
    let header = TuiRow::new(vec![
        Cell::from("TIME"),
        Cell::from("KIND"),
        Cell::from("PROTO"),
        Cell::from("COMM"),
        Cell::from("REMOTE"),
        Cell::from("PORT"),
    ])
    .style(theme.header())
    .height(1);

    let body: Vec<TuiRow> = app
        .history
        .iter()
        .map(|e| {
            let ts = time::OffsetDateTime::from_unix_timestamp_nanos((e.ts_ms as i128) * 1_000_000)
                .map(|d| {
                    format!(
                        "{:02}:{:02}:{:02}",
                        d.hour(),
                        d.minute(),
                        d.second()
                    )
                })
                .unwrap_or_default();
            let style = match e.kind.as_str() {
                "blocked" => theme.blocked(),
                "close" => theme.subtle(),
                _ => Style::default().fg(theme.fg),
            };
            TuiRow::new(vec![
                Cell::from(ts),
                Cell::from(e.kind.clone()),
                Cell::from(e.protocol.clone()),
                Cell::from(e.comm.clone().unwrap_or_default()),
                Cell::from(e.raddr.clone().unwrap_or_default()),
                Cell::from(e.rport.map(|v| v.to_string()).unwrap_or_default()),
            ])
            .style(style)
        })
        .collect();

    let widths = [
        Constraint::Length(10),
        Constraint::Length(8),
        Constraint::Length(6),
        Constraint::Length(16),
        Constraint::Length(28),
        Constraint::Length(6),
    ];
    let table = Table::new(body, widths)
        .header(header)
        .highlight_style(theme.selected())
        .highlight_symbol("▶ ")
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.dim))
                .title(" History · p proposes rules from repeat offenders "),
        );

    let mut state = TableState::default();
    if !app.history.is_empty() {
        state.select(Some(app.history_selected.min(app.history.len() - 1)));
    }
    f.render_stateful_widget(table, area, &mut state);
}
