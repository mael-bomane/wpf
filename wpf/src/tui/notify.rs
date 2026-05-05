//! Transient toast stack.

use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
pub enum Level {
    Info,
    Success,
    Warn,
    Error,
}

#[derive(Debug, Clone)]
pub struct Toast {
    pub level: Level,
    pub message: String,
    pub expires_at: Instant,
}

#[derive(Default)]
pub struct Toasts {
    inner: Vec<Toast>,
}

impl Toasts {
    pub fn push(&mut self, level: Level, message: impl Into<String>) {
        self.inner.push(Toast {
            level,
            message: message.into(),
            expires_at: Instant::now() + Duration::from_secs(4),
        });
        if self.inner.len() > 5 {
            self.inner.remove(0);
        }
    }
    pub fn active(&mut self) -> &[Toast] {
        let now = Instant::now();
        self.inner.retain(|t| t.expires_at > now);
        &self.inner
    }
}
