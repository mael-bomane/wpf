//! eBPF-backed implementation of the `Enforcer` trait.
//!
//! Pushes IPv4 / IPv6 blocked entries into the `WPF_BLOCK_V{4,6}` hash maps
//! that `cg_connect4` / `cg_connect6` consult.

use std::sync::Mutex;

use aya::maps::{HashMap as AyaHash, MapData};
use wpf_common::{BlockKeyV4, BlockKeyV6, BlockValue};

use crate::{
    error::{Error, Result},
    rules::{
        enforcer::{v4_be, v6_bytes, Enforcer},
        Rule, RuleTarget,
    },
};

pub struct EbpfEnforcer {
    v4: Mutex<AyaHash<MapData, BlockKeyV4, BlockValue>>,
    v6: Mutex<AyaHash<MapData, BlockKeyV6, BlockValue>>,
}

impl EbpfEnforcer {
    pub fn new(
        v4: AyaHash<MapData, BlockKeyV4, BlockValue>,
        v6: AyaHash<MapData, BlockKeyV6, BlockValue>,
    ) -> Self {
        Self {
            v4: Mutex::new(v4),
            v6: Mutex::new(v6),
        }
    }
}

impl Enforcer for EbpfEnforcer {
    fn add(&self, rule: &Rule) -> Result<()> {
        match &rule.target {
            RuleTarget::Ip(a) => push(self, *a, 0),
            RuleTarget::IpPort(a, p) => push(self, *a, *p),
            _ => Ok(()), // non-kernel-enforceable; handled in userspace
        }
    }

    fn remove(&self, rule: &Rule) -> Result<()> {
        match &rule.target {
            RuleTarget::Ip(a) => pop(self, *a, 0),
            RuleTarget::IpPort(a, p) => pop(self, *a, *p),
            _ => Ok(()),
        }
    }

    fn label(&self) -> &'static str {
        "ebpf"
    }
}

fn push(this: &EbpfEnforcer, a: std::net::IpAddr, port: u16) -> Result<()> {
    let val = BlockValue { flags: 1, _pad: [0; 7] };
    if let Some(addr) = v4_be(a) {
        let key = BlockKeyV4 { addr, port: port.to_be(), _pad: 0 };
        this.v4
            .lock()
            .unwrap()
            .insert(key, val, 0)
            .map_err(|e: aya::maps::MapError| Error::Ebpf(e.to_string()))?;
        return Ok(());
    }
    if let Some(addr) = v6_bytes(a) {
        let key = BlockKeyV6 { addr, port: port.to_be(), _pad: [0; 6] };
        this.v6
            .lock()
            .unwrap()
            .insert(key, val, 0)
            .map_err(|e: aya::maps::MapError| Error::Ebpf(e.to_string()))?;
    }
    Ok(())
}

fn pop(this: &EbpfEnforcer, a: std::net::IpAddr, port: u16) -> Result<()> {
    if let Some(addr) = v4_be(a) {
        let key = BlockKeyV4 { addr, port: port.to_be(), _pad: 0 };
        let _ = this.v4.lock().unwrap().remove(&key);
        return Ok(());
    }
    if let Some(addr) = v6_bytes(a) {
        let key = BlockKeyV6 { addr, port: port.to_be(), _pad: [0; 6] };
        let _ = this.v6.lock().unwrap().remove(&key);
    }
    Ok(())
}
