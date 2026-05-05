//! Ratatui-based TUI.
//!
//! Architecture:
//!   * `app`   — global state + reducer over `AppEvent`s
//!   * `input` — keyboard/mouse event translation → `AppEvent`
//!   * `render`— pure presentation
//!   * `theme` — colour palette
//!   * `views` — per-tab renderers
//!   * `notify`— transient toast stack

pub mod app;
pub mod input;
pub mod notify;
pub mod render;
pub mod theme;
pub mod views;

use std::{io, time::Duration};

use crossterm::{
    event::{DisableMouseCapture, EnableMouseCapture},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::CrosstermBackend, Terminal};
use tokio::sync::mpsc;

use crate::{
    bus::{ConnEvent, EventRx},
    config::Config,
    error::Result,
    rules::RuleEngine,
    store::Store,
};

pub use app::{App, AppEvent};

/// Entry point — sets up the terminal, runs the event loop, restores the
/// terminal on exit regardless of success.
pub async fn run(
    cfg: Config,
    store: Store,
    engine: RuleEngine,
    mut event_rx: EventRx,
) -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;

    let (app_tx, app_rx) = mpsc::unbounded_channel::<AppEvent>();

    // Input task: poll crossterm, push AppEvent::Input.
    let input_tx = app_tx.clone();
    let input_task = tokio::task::spawn_blocking(move || input::run(input_tx));

    // Connection-event fan-in: convert bus messages into AppEvent::Conn.
    let conn_tx = app_tx.clone();
    let conn_task = tokio::spawn(async move {
        loop {
            match event_rx.recv().await {
                Ok(ev) => {
                    if conn_tx.send(AppEvent::Conn(ev)).is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    let _ = conn_tx.send(AppEvent::Lagged(n));
                }
                Err(_) => break,
            }
        }
    });

    // Periodic tick for redraw coalescing.
    let tick_tx = app_tx.clone();
    let tick = Duration::from_millis(cfg.tick_ms);
    let tick_task = tokio::spawn(async move {
        let mut iv = tokio::time::interval(tick);
        iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            iv.tick().await;
            if tick_tx.send(AppEvent::Tick).is_err() {
                break;
            }
        }
    });

    let mut app = App::new(cfg, store, engine);
    let res = app.run(&mut terminal, app_rx).await;

    tick_task.abort();
    conn_task.abort();
    // input_task ends on its own after sees quit signal via stdin close.
    let _ = input_task.await;

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen, DisableMouseCapture)?;
    terminal.show_cursor()?;
    res.map_err(Into::into)
}

/// Unused helper re-export hint.
#[allow(dead_code)]
fn _send(tx: &mpsc::UnboundedSender<AppEvent>, ev: AppEvent) {
    let _ = tx.send(ev);
}

#[allow(dead_code)]
fn _decl(cev: ConnEvent) -> ConnEvent {
    cev
}
