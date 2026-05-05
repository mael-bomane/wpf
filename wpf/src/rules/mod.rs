//! Rule engine.
//!
//! A `Rule` captures operator intent ("block remote IP 1.2.3.4", "block all
//! connections from Zoom"). The engine holds the authoritative in-memory
//! set, pushes the kernel-enforceable subset to the eBPF block maps via the
//! `Enforcer` trait, and reports back whether a given `Connection` matches
//! any active rule (used to paint the live view).

pub mod enforcer;

use std::{
    collections::HashMap,
    net::IpAddr,
    str::FromStr,
    sync::{Arc, RwLock},
};

use serde::{Deserialize, Serialize};

use crate::{
    error::{Error, Result},
    store::Store,
};

#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RuleId(pub i64);

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleKind {
    Block,
    Allow, // reserved for later
}

impl RuleKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Allow => "allow",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "block" => Some(Self::Block),
            "allow" => Some(Self::Allow),
            _ => None,
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleScope {
    /// Dropped when the daemon exits.
    Session,
    /// Stored in SQLite and re-applied on next startup.
    Persistent,
}

impl RuleScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Persistent => "persistent",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "session" => Some(Self::Session),
            "persistent" => Some(Self::Persistent),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleTarget {
    Ip(IpAddr),
    IpPort(IpAddr, u16),
    Domain(String),
    ProcName(String),
    Pid(u32),
}

impl RuleTarget {
    pub fn parse(kind: &str, value: &str) -> Option<Self> {
        match kind {
            "ip" => IpAddr::from_str(value).ok().map(Self::Ip),
            "ip_port" => {
                let (a, p) = value.rsplit_once(':')?;
                Some(Self::IpPort(IpAddr::from_str(a).ok()?, p.parse().ok()?))
            }
            "domain" => Some(Self::Domain(value.to_string())),
            "proc_name" => Some(Self::ProcName(value.to_string())),
            "pid" => value.parse().ok().map(Self::Pid),
            _ => None,
        }
    }
    pub fn kernel_enforceable(&self) -> bool {
        matches!(self, Self::Ip(_) | Self::IpPort(_, _))
    }
    pub fn display_kind(&self) -> &'static str {
        match self {
            Self::Ip(_) => "ip",
            Self::IpPort(_, _) => "ip:port",
            Self::Domain(_) => "domain",
            Self::ProcName(_) => "proc",
            Self::Pid(_) => "pid",
        }
    }
    pub fn display_value(&self) -> String {
        match self {
            Self::Ip(a) => a.to_string(),
            Self::IpPort(a, p) => format!("{a}:{p}"),
            Self::Domain(s) => s.clone(),
            Self::ProcName(s) => s.clone(),
            Self::Pid(p) => p.to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub id: Option<RuleId>,
    pub kind: RuleKind,
    pub scope: RuleScope,
    pub target: RuleTarget,
    pub note: Option<String>,
    pub active: bool,
    pub created_at_ms: i64,
}

impl Rule {
    pub fn new_block(scope: RuleScope, target: RuleTarget, note: Option<String>) -> Self {
        Self {
            id: None,
            kind: RuleKind::Block,
            scope,
            target,
            note,
            active: true,
            created_at_ms: crate::store::now_ms(),
        }
    }
}

/// Snapshot-style in-memory rule index used by the TUI and the event pipeline
/// to colourise rows and by `RuleEngine::matches_connection` to flag hits.
#[derive(Debug, Default, Clone)]
pub struct RuleIndex {
    pub ip: HashMap<IpAddr, RuleId>,
    pub ip_port: HashMap<(IpAddr, u16), RuleId>,
    pub domain: HashMap<String, RuleId>,
    pub proc_name: HashMap<String, RuleId>,
    pub pid: HashMap<u32, RuleId>,
}

impl RuleIndex {
    pub fn match_connection(
        &self,
        raddr: Option<&IpAddr>,
        rport: Option<u16>,
        pid: Option<u32>,
        comm: Option<&str>,
        domain: Option<&str>,
    ) -> Option<RuleId> {
        if let (Some(a), Some(p)) = (raddr, rport) {
            if let Some(id) = self.ip_port.get(&(*a, p)) {
                return Some(*id);
            }
        }
        if let Some(a) = raddr {
            if let Some(id) = self.ip.get(a) {
                return Some(*id);
            }
        }
        if let Some(d) = domain {
            if let Some(id) = self.domain.get(d) {
                return Some(*id);
            }
        }
        if let Some(c) = comm {
            if let Some(id) = self.proc_name.get(c) {
                return Some(*id);
            }
        }
        if let Some(p) = pid {
            if let Some(id) = self.pid.get(&p) {
                return Some(*id);
            }
        }
        None
    }
}

/// Authoritative rule store — combines SQLite persistence with the kernel
/// enforcer. Cheap to clone thanks to interior `Arc<RwLock<_>>`.
#[derive(Clone)]
pub struct RuleEngine {
    store: Store,
    enforcer: Arc<dyn enforcer::Enforcer>,
    inner: Arc<RwLock<Inner>>,
}

#[derive(Default)]
struct Inner {
    by_id: HashMap<RuleId, Rule>,
    session_ids: Vec<RuleId>,
    next_session_id: i64,
    index: RuleIndex,
}

impl RuleEngine {
    pub fn new(store: Store, enforcer: Arc<dyn enforcer::Enforcer>) -> Result<Self> {
        let mut inner = Inner::default();
        // Load persistent rules from the DB.
        for r in store.list_rules()? {
            if !r.active {
                continue;
            }
            let id = r.id.ok_or_else(|| Error::Rule("rule missing id".into()))?;
            if r.target.kernel_enforceable() {
                enforcer.add(&r)?;
            }
            inner.index_rule(id, &r);
            inner.by_id.insert(id, r);
        }
        Ok(Self {
            store,
            enforcer,
            inner: Arc::new(RwLock::new(inner)),
        })
    }

    pub fn add(&self, mut rule: Rule) -> Result<RuleId> {
        self.validate(&rule)?;
        let id = match rule.scope {
            RuleScope::Persistent => {
                let id = self.store.upsert_rule(&rule)?;
                rule.id = Some(id);
                id
            }
            RuleScope::Session => {
                let mut inner = self.inner.write().unwrap();
                inner.next_session_id -= 1; // negative ids for session-only
                let id = RuleId(inner.next_session_id);
                rule.id = Some(id);
                inner.session_ids.push(id);
                id
            }
        };
        if rule.target.kernel_enforceable() {
            self.enforcer.add(&rule)?;
        }
        {
            let mut inner = self.inner.write().unwrap();
            inner.index_rule(id, &rule);
            inner.by_id.insert(id, rule.clone());
        }
        self.store.log_action(
            "rule_add",
            &format!(
                "scope={} kind={} target={}={}",
                rule.scope.as_str(),
                rule.kind.as_str(),
                rule.target.display_kind(),
                rule.target.display_value()
            ),
        )?;
        Ok(id)
    }

    pub fn remove(&self, id: RuleId) -> Result<()> {
        let rule = {
            let mut inner = self.inner.write().unwrap();
            inner.session_ids.retain(|x| *x != id);
            let rule = inner.by_id.remove(&id);
            if let Some(r) = &rule {
                inner.deindex_rule(id, r);
            }
            rule
        };
        let Some(rule) = rule else {
            return Err(Error::Rule(format!("rule {} not found", id.0)));
        };
        if rule.target.kernel_enforceable() {
            let _ = self.enforcer.remove(&rule); // best-effort; map may be gone
        }
        if matches!(rule.scope, RuleScope::Persistent) {
            self.store.delete_rule(id)?;
        }
        self.store.log_action(
            "rule_remove",
            &format!(
                "kind={} target={}={}",
                rule.kind.as_str(),
                rule.target.display_kind(),
                rule.target.display_value()
            ),
        )?;
        Ok(())
    }

    pub fn snapshot(&self) -> Vec<Rule> {
        let inner = self.inner.read().unwrap();
        let mut v: Vec<Rule> = inner.by_id.values().cloned().collect();
        v.sort_by_key(|r| -r.created_at_ms);
        v
    }

    pub fn index_snapshot(&self) -> RuleIndex {
        self.inner.read().unwrap().index.clone()
    }

    fn validate(&self, rule: &Rule) -> Result<()> {
        let inner = self.inner.read().unwrap();
        for existing in inner.by_id.values() {
            if existing.kind == rule.kind && existing.target == rule.target {
                return Err(Error::Rule("duplicate rule".into()));
            }
        }
        match &rule.target {
            RuleTarget::Domain(s) | RuleTarget::ProcName(s) if s.trim().is_empty() => {
                Err(Error::Rule("target cannot be empty".into()))
            }
            _ => Ok(()),
        }
    }
}

impl Inner {
    fn index_rule(&mut self, id: RuleId, r: &Rule) {
        if r.kind != RuleKind::Block || !r.active {
            return;
        }
        match &r.target {
            RuleTarget::Ip(a) => {
                self.index.ip.insert(*a, id);
            }
            RuleTarget::IpPort(a, p) => {
                self.index.ip_port.insert((*a, *p), id);
            }
            RuleTarget::Domain(d) => {
                self.index.domain.insert(d.clone(), id);
            }
            RuleTarget::ProcName(n) => {
                self.index.proc_name.insert(n.clone(), id);
            }
            RuleTarget::Pid(p) => {
                self.index.pid.insert(*p, id);
            }
        }
    }
    fn deindex_rule(&mut self, _id: RuleId, r: &Rule) {
        match &r.target {
            RuleTarget::Ip(a) => {
                self.index.ip.remove(a);
            }
            RuleTarget::IpPort(a, p) => {
                self.index.ip_port.remove(&(*a, *p));
            }
            RuleTarget::Domain(d) => {
                self.index.domain.remove(d);
            }
            RuleTarget::ProcName(n) => {
                self.index.proc_name.remove(n);
            }
            RuleTarget::Pid(p) => {
                self.index.pid.remove(p);
            }
        }
    }
}
