//! Cross-module messaging primitives.
//!
//! The event pipeline produces `ConnEvent` values, fanned out to:
//!   * the persistence task (writes to SQLite)
//!   * the TUI state (updates the live table)
//!
//! We use unbounded channels for correctness under burst load; back-pressure
//! is applied kernel-side by the ring-buffer capacity and the dedupe LRU.

use std::net::IpAddr;

use tokio::sync::broadcast;

#[derive(Debug, Clone)]
pub enum ConnEvent {
    Observed(ConnSnapshot),
    Blocked(ConnSnapshot),
    Closed(ConnKey),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConnKey {
    pub protocol: wpf_common::Protocol,
    pub laddr: Option<IpAddr>,
    pub lport: Option<u16>,
    pub raddr: Option<IpAddr>,
    pub rport: Option<u16>,
    pub pid: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct ConnSnapshot {
    pub key: ConnKey,
    pub direction: wpf_common::Direction,
    pub comm: Option<String>,
    pub uid: Option<u32>,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub domain: Option<String>,
    pub state: Option<&'static str>,
}

pub type EventTx = broadcast::Sender<ConnEvent>;
pub type EventRx = broadcast::Receiver<ConnEvent>;

pub fn channel() -> (EventTx, EventRx) {
    let (tx, rx) = broadcast::channel(4096);
    (tx, rx)
}
