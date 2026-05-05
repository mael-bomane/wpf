//! Subscriber that writes every observed `ConnEvent` to SQLite.
//!
//! Decoupled from the TUI so UI churn cannot slow down persistence (and vice
//! versa). We take a broadcast subscriber, drain it as fast as we can, and
//! batch writes using the r2d2 pool's implicit connection reuse.

use crate::{
    bus::{ConnEvent, ConnSnapshot, EventRx},
    store::{NewEvent, Store},
};

pub async fn run(mut rx: EventRx, store: Store) {
    loop {
        match rx.recv().await {
            Ok(ConnEvent::Observed(s)) => write(&store, &s, "connect"),
            Ok(ConnEvent::Blocked(s)) => write(&store, &s, "blocked"),
            Ok(ConnEvent::Closed(_key)) => {
                // Close events are low-value for forensics on their own;
                // the initial connect row is what matters. Skip for now,
                // wire up a dedicated table in a later iteration.
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                tracing::warn!("persist task lagged by {n} events");
            }
            Err(_) => break,
        }
    }
}

fn write(store: &Store, s: &ConnSnapshot, kind: &str) {
    let proto = match s.key.protocol {
        wpf_common::Protocol::Tcp => "tcp",
        wpf_common::Protocol::Udp => "udp",
        _ => "other",
    };
    let dir = match s.direction {
        wpf_common::Direction::Inbound => "in",
        wpf_common::Direction::Outbound => "out",
        _ => "unknown",
    };
    if let Err(e) = store.insert_event(NewEvent {
        ts_ms: s.last_seen_ms,
        kind,
        protocol: proto,
        direction: dir,
        pid: s.key.pid,
        uid: s.uid,
        comm: s.comm.as_deref(),
        laddr: s.key.laddr,
        lport: s.key.lport,
        raddr: s.key.raddr,
        rport: s.key.rport,
        bytes_sent: s.bytes_sent,
        bytes_recv: s.bytes_recv,
        domain: s.domain.as_deref(),
    }) {
        tracing::warn!("store insert: {e}");
    }
}
