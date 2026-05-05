//! Frame renderer.
//!
//! Layout:
//!   +--------------------------------------------------------+
//!   |  wpf — STATUS ────────── tabs [Live Rules History …]   |   <- header
//!   +------------------------------------+-------------------+
//!   |  Main content (per active tab)     |  Inspector        |
//!   |                                    |                   |
//!   +------------------------------------+-------------------+
//!   |  status bar / hints / toast stack                      |
//!   +--------------------------------------------------------+

use ratatui::{
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph, Tabs, Wrap},
    Frame,
};

use super::{
    app::{App, Modal, Tab},
    views, theme::Theme,
};

pub fn draw(f: &mut Frame<'_>, app: &mut App) {
    let size = f.area();
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Min(5),
            Constraint::Length(2),
        ])
        .split(size);

    draw_header(f, root[0], app);
    let main_area = root[1];
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(66), Constraint::Percentage(34)])
        .split(main_area);

    match app.tab {
        Tab::Live => views::live::draw(f, cols[0], app),
        Tab::Rules => views::rules::draw(f, cols[0], app),
        Tab::History => views::history::draw(f, cols[0], app),
        Tab::Help => views::help::draw(f, cols[0], app),
        Tab::Settings => views::settings::draw(f, cols[0], app),
    }
    views::inspector::draw(f, cols[1], app);

    draw_statusbar(f, root[2], app);

    // Modals.
    match app.modal {
        Modal::None => {}
        Modal::ConfirmQuit => draw_modal(
            f,
            size,
            "Quit wpf?",
            &[Line::from("Press y/⏎ to quit, any other key to cancel.")],
            &app.theme,
        ),
        Modal::ConfirmBlock => draw_modal(
            f,
            size,
            "Block",
            &[
                Line::from("i = block remote IP (persistent)"),
                Line::from("p = block remote IP:port (persistent)"),
                Line::from("c = block process name (persistent)"),
                Line::from("s = block remote IP (session only)"),
                Line::from("P = block PID for this session"),
                Line::from(""),
                Line::from(Span::styled("Esc cancels.", app.theme.subtle())),
            ],
            &app.theme,
        ),
        Modal::ConfirmUnblock => draw_modal(
            f,
            size,
            "Unblock?",
            &[Line::from("Press y/⏎ to remove the matching rule.")],
            &app.theme,
        ),
        Modal::PromptFilter => {}
        Modal::RuleReview => draw_modal(
            f,
            size,
            "Proposed rules",
            &proposal_lines(app),
            &app.theme,
        ),
    }

    draw_toasts(f, size, app);
}

fn draw_header(f: &mut Frame<'_>, area: Rect, app: &mut App) {
    let theme = &app.theme;
    let layout = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(20), Constraint::Length(60)])
        .split(area);

    let title = Paragraph::new(Line::from(vec![
        Span::styled(" wpf ", theme.header()),
        Span::raw(" "),
        Span::styled("Watchful Packet Firewall", theme.title()),
        Span::raw("  "),
        Span::styled(
            format!(
                "{} conn · {} rules · up {}s",
                app.conns.len(),
                app.engine.snapshot().len(),
                app.started_at.elapsed().as_secs()
            ),
            theme.subtle(),
        ),
    ]));
    f.render_widget(title, layout[0]);

    let titles: Vec<Line> = app
        .tabs
        .iter()
        .map(|t| {
            let label = format!(" {} ", t.title());
            if *t == app.tab {
                Line::from(Span::styled(label, theme.header()))
            } else {
                Line::from(Span::styled(label, Style::default().fg(theme.fg).add_modifier(Modifier::DIM)))
            }
        })
        .collect();
    let tabs = Tabs::new(titles)
        .divider("│")
        .select(app.tabs.iter().position(|t| *t == app.tab).unwrap_or(0));
    f.render_widget(tabs, layout[1]);
}

fn draw_statusbar(f: &mut Frame<'_>, area: Rect, app: &mut App) {
    let theme = &app.theme;
    let mut spans = vec![
        Span::styled(" q ", theme.header()),
        Span::raw(" quit   "),
        Span::styled(" Tab ", theme.header()),
        Span::raw(" next view   "),
        Span::styled(" / ", theme.header()),
        Span::raw(" search   "),
        Span::styled(" s ", theme.header()),
        Span::raw(" sort   "),
        Span::styled(" b ", theme.header()),
        Span::raw(" block   "),
        Span::styled(" u ", theme.header()),
        Span::raw(" unblock   "),
        Span::styled(" p ", theme.header()),
        Span::raw(" propose   "),
        Span::styled(" ? ", theme.header()),
        Span::raw(" help"),
    ];
    if app.search_mode {
        spans = vec![
            Span::styled(" search ", theme.header()),
            Span::raw(" "),
            Span::styled(&app.filter, theme.title()),
            Span::styled(" ⏎ apply · Esc cancel", theme.subtle()),
        ];
    }
    let status = Paragraph::new(Line::from(spans)).alignment(Alignment::Left);
    let lay = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Length(1)])
        .split(area);
    f.render_widget(status, lay[0]);

    let right = if app.dropped_events > 0 {
        format!("dropped events: {}", app.dropped_events)
    } else if !app.filter.is_empty() {
        format!("filter: \"{}\"", app.filter)
    } else {
        String::new()
    };
    let info = Paragraph::new(Line::from(Span::styled(right, theme.subtle())))
        .alignment(Alignment::Right);
    f.render_widget(info, lay[1]);
}

fn draw_modal(f: &mut Frame<'_>, area: Rect, title: &str, lines: &[Line<'_>], theme: &Theme) {
    let popup = centered_rect(60, 40, area);
    f.render_widget(Clear, popup);
    let block = Block::default()
        .title(Span::styled(format!("  {title}  "), theme.title()))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.accent));
    let para = Paragraph::new(lines.to_vec())
        .block(block)
        .wrap(Wrap { trim: true });
    f.render_widget(para, popup);
}

fn draw_toasts(f: &mut Frame<'_>, area: Rect, app: &mut App) {
    let theme = &app.theme;
    let toasts = app.toasts.active().to_vec();
    if toasts.is_empty() {
        return;
    }
    let h = (toasts.len() as u16).min(5) + 2;
    let w = 50.min(area.width.saturating_sub(4));
    let r = Rect {
        x: area.x + area.width.saturating_sub(w + 2),
        y: area.y + area.height.saturating_sub(h + 2),
        width: w,
        height: h,
    };
    f.render_widget(Clear, r);
    let lines: Vec<Line> = toasts
        .iter()
        .map(|t| {
            let style = match t.level {
                super::notify::Level::Info => theme.dim_text(),
                super::notify::Level::Success => theme.ok(),
                super::notify::Level::Warn => theme.suspicious(),
                super::notify::Level::Error => theme.blocked(),
            };
            Line::from(Span::styled(format!(" • {}", t.message), style))
        })
        .collect();
    let para = Paragraph::new(lines).block(
        Block::default()
            .title(Span::styled("  events  ", theme.title()))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme.dim)),
    );
    f.render_widget(para, r);
}

fn proposal_lines<'a>(app: &'a App) -> Vec<Line<'a>> {
    let mut lines = vec![Line::from(Span::styled(
        "Review proposed block rules — y to accept all, n/Esc to cancel",
        app.theme.subtle(),
    ))];
    for r in &app.proposals {
        lines.push(Line::from(vec![
            Span::styled("  • ", app.theme.title()),
            Span::raw(format!(
                "{}={}",
                r.target.display_kind(),
                r.target.display_value()
            )),
            Span::raw("  "),
            Span::styled(
                r.note.clone().unwrap_or_default(),
                app.theme.subtle(),
            ),
        ]));
    }
    lines
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let v = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(v[1])[1]
}
