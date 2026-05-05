//! Blocking crossterm input loop.
//!
//! Runs on a dedicated blocking thread (see `tui::run`). Every input event is
//! translated to an `AppEvent::Input`. We exit when the channel is closed,
//! which happens when the main task drops its half on quit.

use std::time::Duration;

use crossterm::event::{self, Event, KeyEvent};
use tokio::sync::mpsc::UnboundedSender;

use super::AppEvent;

pub fn run(tx: UnboundedSender<AppEvent>) {
    loop {
        match event::poll(Duration::from_millis(200)) {
            Ok(true) => {}
            Ok(false) => {
                if tx.is_closed() {
                    break;
                }
                continue;
            }
            Err(_) => break,
        }
        let ev = match event::read() {
            Ok(e) => e,
            Err(_) => break,
        };
        match ev {
            Event::Key(k) => {
                if tx.send(AppEvent::Input(Input::Key(k))).is_err() {
                    break;
                }
            }
            Event::Resize(_, _) => {
                if tx.send(AppEvent::Input(Input::Resize)).is_err() {
                    break;
                }
            }
            _ => {}
        }
    }
}

#[derive(Debug, Clone)]
pub enum Input {
    Key(KeyEvent),
    Resize,
}
