//! Bridge between userspace rules and the kernel block maps.
//!
//! The `Enforcer` trait abstracts the kernel interaction so:
//!   * release builds can use the real eBPF-backed enforcer;
//!   * unit tests and `wpf rules`/`wpf export` admin commands can use
//!     `NullEnforcer` with zero side effects.

use std::{
    net::IpAddr,
    sync::{Arc, Mutex},
};

use crate::{error::Result, rules::Rule};

pub trait Enforcer: Send + Sync {
    fn add(&self, rule: &Rule) -> Result<()>;
    fn remove(&self, rule: &Rule) -> Result<()>;
    fn label(&self) -> &'static str;
}

/// No-op enforcer for tests and CLI admin paths that don't load eBPF. It
/// records pushes/pulls so callers can assert on intent.
pub struct NullEnforcer {
    pub records: Arc<Mutex<Vec<String>>>,
}

impl NullEnforcer {
    pub fn new() -> Self {
        Self {
            records: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl Default for NullEnforcer {
    fn default() -> Self {
        Self::new()
    }
}

impl Enforcer for NullEnforcer {
    fn add(&self, rule: &Rule) -> Result<()> {
        self.records
            .lock()
            .unwrap()
            .push(format!("+{}={}", rule.target.display_kind(), rule.target.display_value()));
        Ok(())
    }
    fn remove(&self, rule: &Rule) -> Result<()> {
        self.records
            .lock()
            .unwrap()
            .push(format!("-{}={}", rule.target.display_kind(), rule.target.display_value()));
        Ok(())
    }
    fn label(&self) -> &'static str {
        "null"
    }
}

/// Helper: compute a network-order `u32` from an `IpAddr`, if it's v4.
#[inline]
pub fn v4_be(a: IpAddr) -> Option<u32> {
    match a {
        IpAddr::V4(v4) => Some(u32::from_be_bytes(v4.octets())),
        _ => None,
    }
}
#[inline]
pub fn v6_bytes(a: IpAddr) -> Option<[u8; 16]> {
    match a {
        IpAddr::V6(v6) => Some(v6.octets()),
        _ => None,
    }
}
