use ratatui::{
    layout::{Constraint, Rect},
    style::{Modifier, Style},
    text::Line,
    widgets::{Block, Borders, Cell, Row as TuiRow, Table, TableState},
    Frame,
};

use crate::tui::app::App;

pub fn draw(f: &mut Frame<'_>, area: Rect, app: &mut App) {
    let rows = app.visible();
    let theme = &app.theme;

    let header = TuiRow::new(vec![
        Cell::from(" "),
        Cell::from("PROTO"),
        Cell::from("PID"),
        Cell::from("PROCESS"),
        Cell::from("LOCAL"),
        Cell::from("REMOTE"),
        Cell::from("DOMAIN"),
        Cell::from("STATE"),
        Cell::from("TX/RX"),
        Cell::from("AGE"),
    ])
    .style(theme.header())
    .height(1);

    let now = crate::tui::app::now_ms();
    let body: Vec<TuiRow> = rows
        .iter()
        .map(|r| {
            let snap = &r.snap;
            let proto = match snap.key.protocol {
                wpf_common::Protocol::Tcp => "tcp",
                wpf_common::Protocol::Udp => "udp",
                _ => "?",
            };
            let pid = snap.key.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into());
            let comm = snap.comm.clone().unwrap_or_else(|| "?".into());
            let local = fmt_addr(snap.key.laddr, snap.key.lport);
            let remote = fmt_addr(snap.key.raddr, snap.key.rport);
            let domain = snap.domain.clone().unwrap_or_default();
            let state = snap.state.unwrap_or("").to_string();
            let bytes = format!(
                "{}/{}",
                human_bytes(snap.bytes_sent),
                human_bytes(snap.bytes_recv)
            );
            let age = {
                let ms = (now - snap.last_seen_ms).max(0);
                if ms < 1_000 {
                    format!("{}ms", ms)
                } else if ms < 60_000 {
                    format!("{}s", ms / 1_000)
                } else {
                    format!("{}m", ms / 60_000)
                }
            };
            let marker = if r.marked { "★" } else { " " };
            let style = if r.rule_match {
                theme.blocked()
            } else if r.suspicious {
                theme.suspicious()
            } else {
                Style::default().fg(theme.fg)
            };
            TuiRow::new(vec![
                Cell::from(marker),
                Cell::from(proto),
                Cell::from(pid),
                Cell::from(comm),
                Cell::from(local),
                Cell::from(remote),
                Cell::from(domain),
                Cell::from(state),
                Cell::from(bytes),
                Cell::from(age),
            ])
            .style(style)
        })
        .collect();

    let widths = [
        Constraint::Length(1),
        Constraint::Length(5),
        Constraint::Length(7),
        Constraint::Length(16),
        Constraint::Length(22),
        Constraint::Length(22),
        Constraint::Length(18),
        Constraint::Length(11),
        Constraint::Length(14),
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
                .title(Line::from(vec![
                    " Live connections ".into(),
                    format!("(sort: {}{}) ", app.sort.label(), if app.sort_desc { "▼" } else { "▲" })
                        .into(),
                ]))
                .title_style(theme.title().add_modifier(Modifier::BOLD)),
        );

    let mut state = TableState::default();
    if !rows.is_empty() {
        state.select(Some(app.selected.min(rows.len() - 1)));
    }
    f.render_stateful_widget(table, area, &mut state);
}

fn fmt_addr(a: Option<std::net::IpAddr>, p: Option<u16>) -> String {
    match (a, p) {
        (Some(ip), Some(port)) => match ip {
            std::net::IpAddr::V4(_) => format!("{}:{}", ip, port),
            std::net::IpAddr::V6(_) => format!("[{}]:{}", ip, port),
        },
        (Some(ip), None) => ip.to_string(),
        _ => "-".into(),
    }
}

fn human_bytes(n: u64) -> String {
    const UNITS: &[&str] = &["B", "K", "M", "G"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u + 1 < UNITS.len() {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n}{}", UNITS[u])
    } else {
        format!("{v:.1}{}", UNITS[u])
    }
}
