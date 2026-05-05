use ratatui::{
    layout::Rect,
    style::Style,
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph, Wrap},
    Frame,
};

use crate::{
    enrich::proc,
    tui::app::{App, Tab},
};

pub fn draw(f: &mut Frame<'_>, area: Rect, app: &App) {
    let theme = &app.theme;
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.dim))
        .title(Span::styled(" Inspector ", theme.title()));

    let lines = match app.tab {
        Tab::Live => inspect_live(app),
        Tab::Rules => inspect_rule(app),
        Tab::History => inspect_history(app),
        _ => vec![Line::from(Span::styled(
            "No inspectable item.",
            theme.subtle(),
        ))],
    };

    let para = Paragraph::new(lines).block(block).wrap(Wrap { trim: true });
    f.render_widget(para, area);
}

fn inspect_live(app: &App) -> Vec<Line<'_>> {
    let rows = app.visible();
    let Some(row) = rows.get(app.selected) else {
        return vec![Line::from("no connection selected")];
    };
    let s = &row.snap;
    let mut out = Vec::new();
    out.push(Line::from(vec![
        Span::styled("process ", app.theme.subtle()),
        Span::raw(s.comm.clone().unwrap_or_else(|| "?".into())),
    ]));
    if let Some(pid) = s.key.pid {
        let cmd = proc::cmdline(pid).unwrap_or_default();
        out.push(Line::from(vec![
            Span::styled("pid     ", app.theme.subtle()),
            Span::raw(pid.to_string()),
        ]));
        if !cmd.is_empty() {
            out.push(Line::from(vec![
                Span::styled("cmd     ", app.theme.subtle()),
                Span::raw(cmd),
            ]));
        }
    }
    if let Some(uid) = s.uid {
        out.push(Line::from(vec![
            Span::styled("uid     ", app.theme.subtle()),
            Span::raw(uid.to_string()),
        ]));
    }
    out.push(Line::from(vec![
        Span::styled("proto   ", app.theme.subtle()),
        Span::raw(match s.key.protocol {
            wpf_common::Protocol::Tcp => "TCP",
            wpf_common::Protocol::Udp => "UDP",
            _ => "?",
        }),
    ]));
    out.push(Line::from(vec![
        Span::styled("local   ", app.theme.subtle()),
        Span::raw(fmt(s.key.laddr, s.key.lport)),
    ]));
    out.push(Line::from(vec![
        Span::styled("remote  ", app.theme.subtle()),
        Span::raw(fmt(s.key.raddr, s.key.rport)),
    ]));
    if let Some(d) = &s.domain {
        out.push(Line::from(vec![
            Span::styled("domain  ", app.theme.subtle()),
            Span::raw(d.clone()),
        ]));
    }
    if let Some(state) = s.state {
        out.push(Line::from(vec![
            Span::styled("state   ", app.theme.subtle()),
            Span::raw(state.to_string()),
        ]));
    }
    out.push(Line::from(vec![
        Span::styled("bytes   ", app.theme.subtle()),
        Span::raw(format!("tx {} · rx {}", s.bytes_sent, s.bytes_recv)),
    ]));
    let first = time::OffsetDateTime::from_unix_timestamp_nanos((s.first_seen_ms as i128) * 1_000_000).ok();
    let last = time::OffsetDateTime::from_unix_timestamp_nanos((s.last_seen_ms as i128) * 1_000_000).ok();
    if let (Some(a), Some(b)) = (first, last) {
        out.push(Line::from(vec![
            Span::styled("first   ", app.theme.subtle()),
            Span::raw(format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", a.year(), a.month() as u8, a.day(), a.hour(), a.minute(), a.second())),
        ]));
        out.push(Line::from(vec![
            Span::styled("last    ", app.theme.subtle()),
            Span::raw(format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", b.year(), b.month() as u8, b.day(), b.hour(), b.minute(), b.second())),
        ]));
    }
    if row.rule_match {
        out.push(Line::from(Span::styled(
            "⛔ blocked by rule",
            app.theme.blocked(),
        )));
    } else if row.suspicious {
        out.push(Line::from(Span::styled(
            "⚠ suspicious port",
            app.theme.suspicious(),
        )));
    }
    out
}

fn inspect_rule(app: &App) -> Vec<Line<'_>> {
    let rules = app.engine.snapshot();
    let Some(r) = rules.get(app.rules_selected) else {
        return vec![Line::from("no rule selected")];
    };
    vec![
        Line::from(vec![
            Span::styled("kind    ", app.theme.subtle()),
            Span::raw(r.kind.as_str()),
        ]),
        Line::from(vec![
            Span::styled("scope   ", app.theme.subtle()),
            Span::raw(r.scope.as_str()),
        ]),
        Line::from(vec![
            Span::styled("target  ", app.theme.subtle()),
            Span::raw(format!("{}={}", r.target.display_kind(), r.target.display_value())),
        ]),
        Line::from(vec![
            Span::styled("active  ", app.theme.subtle()),
            Span::raw(if r.active { "yes" } else { "no" }),
        ]),
        Line::from(vec![
            Span::styled("note    ", app.theme.subtle()),
            Span::raw(r.note.clone().unwrap_or_default()),
        ]),
    ]
}

fn inspect_history(app: &App) -> Vec<Line<'_>> {
    let Some(row) = app.history.get(app.history_selected) else {
        return vec![Line::from("no event")];
    };
    vec![
        Line::from(vec![
            Span::styled("kind    ", app.theme.subtle()),
            Span::raw(row.kind.clone()),
        ]),
        Line::from(vec![
            Span::styled("proto   ", app.theme.subtle()),
            Span::raw(row.protocol.clone()),
        ]),
        Line::from(vec![
            Span::styled("pid     ", app.theme.subtle()),
            Span::raw(
                row.pid
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".into()),
            ),
        ]),
        Line::from(vec![
            Span::styled("comm    ", app.theme.subtle()),
            Span::raw(row.comm.clone().unwrap_or_default()),
        ]),
        Line::from(vec![
            Span::styled("local   ", app.theme.subtle()),
            Span::raw(format!(
                "{}:{}",
                row.laddr.clone().unwrap_or_default(),
                row.lport.unwrap_or(0)
            )),
        ]),
        Line::from(vec![
            Span::styled("remote  ", app.theme.subtle()),
            Span::raw(format!(
                "{}:{}",
                row.raddr.clone().unwrap_or_default(),
                row.rport.unwrap_or(0)
            )),
        ]),
        Line::from(vec![
            Span::styled("bytes   ", app.theme.subtle()),
            Span::raw(format!("tx {} · rx {}", row.bytes_sent, row.bytes_recv)),
        ]),
    ]
}

fn fmt(a: Option<std::net::IpAddr>, p: Option<u16>) -> String {
    match (a, p) {
        (Some(ip), Some(port)) => match ip {
            std::net::IpAddr::V4(_) => format!("{}:{}", ip, port),
            std::net::IpAddr::V6(_) => format!("[{}]:{}", ip, port),
        },
        (Some(ip), None) => ip.to_string(),
        _ => "-".into(),
    }
}
