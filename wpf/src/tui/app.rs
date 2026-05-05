//! Central TUI state and reducer.
//!
//! State is kept deliberately simple: a list of active connections plus a
//! few pieces of derived state (selected index, filter text, ...). Every
//! external signal funnels through `AppEvent` so we have one linear
//! update path — easy to reason about and straightforward to unit test.

use std::{
    collections::HashMap,
    io,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{backend::Backend, Terminal};
use tokio::sync::mpsc::UnboundedReceiver;

use crate::{
    bus::{ConnEvent, ConnKey, ConnSnapshot},
    config::Config,
    rules::{Rule, RuleEngine, RuleIndex, RuleScope, RuleTarget},
    store::{EventRow, Store},
    tui::{
        input::Input,
        notify::{Level, Toasts},
        render,
        theme::Theme,
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Live,
    Rules,
    History,
    Help,
    Settings,
}

impl Tab {
    pub const ALL: [Tab; 5] = [Tab::Live, Tab::Rules, Tab::History, Tab::Help, Tab::Settings];
    pub fn title(self) -> &'static str {
        match self {
            Tab::Live => "Live",
            Tab::Rules => "Rules",
            Tab::History => "History",
            Tab::Help => "Help",
            Tab::Settings => "Settings",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortKey {
    LastSeen,
    Comm,
    Remote,
    Bytes,
    Pid,
}

impl SortKey {
    pub fn next(self) -> Self {
        match self {
            Self::LastSeen => Self::Comm,
            Self::Comm => Self::Remote,
            Self::Remote => Self::Bytes,
            Self::Bytes => Self::Pid,
            Self::Pid => Self::LastSeen,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::LastSeen => "last-seen",
            Self::Comm => "process",
            Self::Remote => "remote",
            Self::Bytes => "bytes",
            Self::Pid => "pid",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Modal {
    None,
    ConfirmBlock,
    ConfirmUnblock,
    ConfirmQuit,
    PromptFilter,
    RuleReview, // review proposals before committing
}

#[derive(Debug)]
pub enum AppEvent {
    Tick,
    Input(Input),
    Conn(ConnEvent),
    Lagged(u64),
}

/// A row in the live table.
#[derive(Debug, Clone)]
pub struct Row {
    pub snap: ConnSnapshot,
    pub rule_match: bool,
    pub suspicious: bool,
    pub marked: bool,
}

pub struct App {
    pub cfg: Config,
    pub store: Store,
    pub engine: RuleEngine,
    pub theme: Theme,
    pub tab: Tab,
    pub tabs: [Tab; 5],

    // Live view state
    pub conns: HashMap<ConnKey, ConnSnapshot>,
    pub marked: std::collections::HashSet<ConnKey>,
    pub filter: String,
    pub search_mode: bool,
    pub sort: SortKey,
    pub sort_desc: bool,
    pub selected: usize,
    pub rules_selected: usize,
    pub history_selected: usize,
    pub rule_index: RuleIndex,

    // History cache
    pub history: Vec<EventRow>,
    pub history_refresh_at: Instant,

    // Proposals from history view
    pub proposals: Vec<Rule>,

    // Global UI state
    pub modal: Modal,
    pub toasts: Toasts,
    pub should_quit: bool,
    pub started_at: Instant,
    pub dropped_events: u64,
}

impl App {
    pub fn new(cfg: Config, store: Store, engine: RuleEngine) -> Self {
        let theme = Theme::new(cfg.theme_accent);
        let rule_index = engine.index_snapshot();
        Self {
            cfg,
            store,
            engine,
            theme,
            tab: Tab::Live,
            tabs: Tab::ALL,
            conns: HashMap::new(),
            marked: Default::default(),
            filter: String::new(),
            search_mode: false,
            sort: SortKey::LastSeen,
            sort_desc: true,
            selected: 0,
            rules_selected: 0,
            history_selected: 0,
            rule_index,
            history: Vec::new(),
            history_refresh_at: Instant::now(),
            proposals: Vec::new(),
            modal: Modal::None,
            toasts: Toasts::default(),
            should_quit: false,
            started_at: Instant::now(),
            dropped_events: 0,
        }
    }

    pub async fn run<B: Backend>(
        &mut self,
        terminal: &mut Terminal<B>,
        mut rx: UnboundedReceiver<AppEvent>,
    ) -> io::Result<()> {
        terminal.draw(|f| render::draw(f, self))?;
        while let Some(ev) = rx.recv().await {
            self.apply(ev);
            if self.should_quit {
                break;
            }
            // Coalesce: draw once per batch.
            terminal.draw(|f| render::draw(f, self))?;
        }
        Ok(())
    }

    fn apply(&mut self, ev: AppEvent) {
        match ev {
            AppEvent::Tick => {
                if self.history_refresh_at.elapsed().as_secs() >= 2 {
                    self.refresh_history();
                }
                // Cheap refresh of rule index (rules can be added by CLI).
                self.rule_index = self.engine.index_snapshot();
                self.prune_stale();
            }
            AppEvent::Input(Input::Key(k)) => self.on_key(k),
            AppEvent::Input(Input::Resize) => {}
            AppEvent::Conn(ConnEvent::Observed(snap)) => self.upsert(snap),
            AppEvent::Conn(ConnEvent::Blocked(snap)) => {
                let key = snap.key.clone();
                self.upsert(snap);
                self.toasts.push(
                    Level::Warn,
                    format!(
                        "blocked {}",
                        key.raddr
                            .map(|a| a.to_string())
                            .unwrap_or_else(|| "?".into())
                    ),
                );
            }
            AppEvent::Conn(ConnEvent::Closed(key)) => {
                self.conns.remove(&key);
                self.marked.remove(&key);
                if self.selected >= self.visible_len().max(1) {
                    self.selected = self.visible_len().saturating_sub(1);
                }
            }
            AppEvent::Lagged(n) => {
                self.dropped_events = self.dropped_events.saturating_add(n);
            }
        }
    }

    fn upsert(&mut self, mut snap: ConnSnapshot) {
        // Cap the in-memory store.
        if self.conns.len() >= self.cfg.live_capacity {
            // Drop the oldest entry by last_seen_ms.
            if let Some((k, _)) = self
                .conns
                .iter()
                .min_by_key(|(_, s)| s.last_seen_ms)
                .map(|(k, v)| (k.clone(), v.clone()))
            {
                self.conns.remove(&k);
            }
        }
        // If we already know this connection, merge rather than overwrite.
        if let Some(existing) = self.conns.get_mut(&snap.key) {
            existing.last_seen_ms = snap.last_seen_ms;
            existing.bytes_sent = existing.bytes_sent.max(snap.bytes_sent);
            existing.bytes_recv = existing.bytes_recv.max(snap.bytes_recv);
            if existing.comm.is_none() {
                existing.comm = snap.comm.take();
            }
            if existing.domain.is_none() {
                existing.domain = snap.domain.take();
            }
        } else {
            self.conns.insert(snap.key.clone(), snap);
        }
    }

    fn prune_stale(&mut self) {
        let cutoff = now_ms() - 30_000; // 30s idle
        self.conns.retain(|_, s| s.last_seen_ms >= cutoff);
    }

    fn refresh_history(&mut self) {
        if let Ok(rows) = self.store.recent_events(500) {
            self.history = rows;
        }
        self.history_refresh_at = Instant::now();
    }

    pub fn visible(&self) -> Vec<Row> {
        let f = self.filter.to_ascii_lowercase();
        let mut rows: Vec<Row> = self
            .conns
            .values()
            .filter(|s| {
                if f.is_empty() {
                    return true;
                }
                let raddr = s.key.raddr.map(|a| a.to_string()).unwrap_or_default();
                let comm = s.comm.as_deref().unwrap_or("");
                let domain = s.domain.as_deref().unwrap_or("");
                raddr.to_ascii_lowercase().contains(&f)
                    || comm.to_ascii_lowercase().contains(&f)
                    || domain.to_ascii_lowercase().contains(&f)
            })
            .map(|s| {
                let rule_match = self
                    .rule_index
                    .match_connection(
                        s.key.raddr.as_ref(),
                        s.key.rport,
                        s.key.pid,
                        s.comm.as_deref(),
                        s.domain.as_deref(),
                    )
                    .is_some();
                let suspicious = !rule_match
                    && s.key.rport.map(|p| p < 1024 && p != 53 && p != 80 && p != 443).unwrap_or(false);
                Row {
                    snap: s.clone(),
                    rule_match,
                    suspicious,
                    marked: self.marked.contains(&s.key),
                }
            })
            .collect();

        match self.sort {
            SortKey::LastSeen => rows.sort_by_key(|r| r.snap.last_seen_ms),
            SortKey::Comm => rows.sort_by(|a, b| a.snap.comm.cmp(&b.snap.comm)),
            SortKey::Remote => rows.sort_by(|a, b| a.snap.key.raddr.cmp(&b.snap.key.raddr)),
            SortKey::Bytes => rows.sort_by_key(|r| r.snap.bytes_sent + r.snap.bytes_recv),
            SortKey::Pid => rows.sort_by_key(|r| r.snap.key.pid.unwrap_or(0)),
        }
        if self.sort_desc {
            rows.reverse();
        }
        rows
    }

    pub fn visible_len(&self) -> usize {
        self.visible().len()
    }

    fn on_key(&mut self, k: KeyEvent) {
        // Modal keys first.
        if self.modal != Modal::None {
            return self.on_modal_key(k);
        }
        if self.search_mode {
            match k.code {
                KeyCode::Esc => {
                    self.search_mode = false;
                    self.filter.clear();
                }
                KeyCode::Enter => {
                    self.search_mode = false;
                }
                KeyCode::Backspace => {
                    self.filter.pop();
                }
                KeyCode::Char(c) => self.filter.push(c),
                _ => {}
            }
            return;
        }

        match (k.code, k.modifiers) {
            (KeyCode::Char('q'), _) | (KeyCode::Char('Q'), _) => self.modal = Modal::ConfirmQuit,
            (KeyCode::Char('c'), KeyModifiers::CONTROL) => self.modal = Modal::ConfirmQuit,
            (KeyCode::Tab, _) | (KeyCode::Char('L'), _) => self.cycle_tab(1),
            (KeyCode::BackTab, _) | (KeyCode::Char('H'), _) => self.cycle_tab(-1),
            (KeyCode::Char('1'), _) => self.tab = Tab::Live,
            (KeyCode::Char('2'), _) => self.tab = Tab::Rules,
            (KeyCode::Char('3'), _) => self.tab = Tab::History,
            (KeyCode::Char('4'), _) => self.tab = Tab::Help,
            (KeyCode::Char('5'), _) => self.tab = Tab::Settings,
            (KeyCode::Char('?'), _) => self.tab = Tab::Help,
            (KeyCode::Down, _) | (KeyCode::Char('j'), _) => self.move_sel(1),
            (KeyCode::Up, _) | (KeyCode::Char('k'), _) => self.move_sel(-1),
            (KeyCode::PageDown, _) => self.move_sel(10),
            (KeyCode::PageUp, _) => self.move_sel(-10),
            (KeyCode::Home, _) | (KeyCode::Char('g'), _) => self.set_sel(0),
            (KeyCode::End, _) | (KeyCode::Char('G'), _) => self.set_sel(usize::MAX),
            (KeyCode::Char('/'), _) => self.search_mode = true,
            (KeyCode::Char('s'), _) => {
                self.sort = self.sort.next();
                self.toasts.push(Level::Info, format!("sort by {}", self.sort.label()));
            }
            (KeyCode::Char('r'), _) => {
                self.sort_desc = !self.sort_desc;
            }
            (KeyCode::Char(' '), _) => self.toggle_mark(),
            (KeyCode::Char('b'), _) => self.modal = Modal::ConfirmBlock,
            (KeyCode::Char('u'), _) => self.modal = Modal::ConfirmUnblock,
            (KeyCode::Char('p'), _) => self.propose_from_history(),
            (KeyCode::Char('d'), _) if self.tab == Tab::Rules => self.delete_selected_rule(),
            (KeyCode::Enter, _) if self.tab == Tab::Rules => self.toggle_selected_rule_active(),
            _ => {}
        }
    }

    fn on_modal_key(&mut self, k: KeyEvent) {
        match self.modal {
            Modal::ConfirmQuit => match k.code {
                KeyCode::Char('y') | KeyCode::Enter => {
                    self.should_quit = true;
                    self.modal = Modal::None;
                }
                _ => self.modal = Modal::None,
            },
            Modal::ConfirmBlock => match k.code {
                KeyCode::Char('i') => self.block_selected(BlockKind::Ip, RuleScope::Persistent),
                KeyCode::Char('p') => self.block_selected(BlockKind::IpPort, RuleScope::Persistent),
                KeyCode::Char('c') => self.block_selected(BlockKind::Comm, RuleScope::Persistent),
                KeyCode::Char('P') => self.block_selected(BlockKind::Pid, RuleScope::Session),
                KeyCode::Char('s') => self.block_selected(BlockKind::Ip, RuleScope::Session),
                _ => self.modal = Modal::None,
            },
            Modal::ConfirmUnblock => match k.code {
                KeyCode::Char('y') | KeyCode::Enter => {
                    self.unblock_selected();
                    self.modal = Modal::None;
                }
                _ => self.modal = Modal::None,
            },
            Modal::RuleReview => match k.code {
                KeyCode::Char('y') | KeyCode::Enter => self.commit_proposals(),
                KeyCode::Char('n') | KeyCode::Esc => {
                    self.proposals.clear();
                    self.modal = Modal::None;
                }
                _ => {}
            },
            _ => self.modal = Modal::None,
        }
    }

    fn cycle_tab(&mut self, delta: isize) {
        let cur = self.tabs.iter().position(|t| *t == self.tab).unwrap_or(0) as isize;
        let n = self.tabs.len() as isize;
        let i = ((cur + delta) % n + n) % n;
        self.tab = self.tabs[i as usize];
    }

    fn move_sel(&mut self, delta: isize) {
        let len = match self.tab {
            Tab::Live => self.visible_len(),
            Tab::Rules => self.engine.snapshot().len(),
            Tab::History => self.history.len(),
            _ => 0,
        };
        if len == 0 {
            return;
        }
        let idx_ref = match self.tab {
            Tab::Live => &mut self.selected,
            Tab::Rules => &mut self.rules_selected,
            Tab::History => &mut self.history_selected,
            _ => return,
        };
        let cur = *idx_ref as isize;
        let new = (cur + delta).clamp(0, (len as isize) - 1) as usize;
        *idx_ref = new;
    }

    fn set_sel(&mut self, idx: usize) {
        let len = match self.tab {
            Tab::Live => self.visible_len(),
            Tab::Rules => self.engine.snapshot().len(),
            Tab::History => self.history.len(),
            _ => 0,
        };
        if len == 0 {
            return;
        }
        let idx_ref = match self.tab {
            Tab::Live => &mut self.selected,
            Tab::Rules => &mut self.rules_selected,
            Tab::History => &mut self.history_selected,
            _ => return,
        };
        *idx_ref = idx.min(len - 1);
    }

    fn toggle_mark(&mut self) {
        if self.tab != Tab::Live {
            return;
        }
        if let Some(row) = self.visible().get(self.selected) {
            let k = row.snap.key.clone();
            if !self.marked.insert(k.clone()) {
                self.marked.remove(&k);
            }
        }
    }

    fn block_selected(&mut self, kind: BlockKind, scope: RuleScope) {
        if self.tab != Tab::Live {
            return;
        }
        let rows = self.visible();
        let Some(row) = rows.get(self.selected) else {
            self.modal = Modal::None;
            return;
        };
        let target = match kind {
            BlockKind::Ip => match row.snap.key.raddr {
                Some(a) => RuleTarget::Ip(a),
                None => return,
            },
            BlockKind::IpPort => match (row.snap.key.raddr, row.snap.key.rport) {
                (Some(a), Some(p)) => RuleTarget::IpPort(a, p),
                _ => return,
            },
            BlockKind::Comm => match row.snap.comm.clone() {
                Some(c) if !c.is_empty() => RuleTarget::ProcName(c),
                _ => return,
            },
            BlockKind::Pid => match row.snap.key.pid {
                Some(p) => RuleTarget::Pid(p),
                None => return,
            },
        };
        let note = row.snap.comm.clone();
        let rule = Rule::new_block(scope, target, note);
        match self.engine.add(rule) {
            Ok(_) => self.toasts.push(Level::Success, format!("rule added ({})", scope.as_str())),
            Err(e) => self.toasts.push(Level::Error, e.to_string()),
        }
        self.modal = Modal::None;
    }

    fn unblock_selected(&mut self) {
        // Resolve by selected row / selected rule depending on tab.
        let rule_id = match self.tab {
            Tab::Live => {
                let rows = self.visible();
                let Some(row) = rows.get(self.selected) else { return };
                self.rule_index.match_connection(
                    row.snap.key.raddr.as_ref(),
                    row.snap.key.rport,
                    row.snap.key.pid,
                    row.snap.comm.as_deref(),
                    row.snap.domain.as_deref(),
                )
            }
            Tab::Rules => {
                self.engine.snapshot().get(self.rules_selected).and_then(|r| r.id)
            }
            _ => None,
        };
        if let Some(id) = rule_id {
            match self.engine.remove(id) {
                Ok(()) => self.toasts.push(Level::Success, "rule removed"),
                Err(e) => self.toasts.push(Level::Error, e.to_string()),
            }
        } else {
            self.toasts.push(Level::Warn, "nothing to unblock");
        }
    }

    fn delete_selected_rule(&mut self) {
        let rules = self.engine.snapshot();
        if let Some(r) = rules.get(self.rules_selected) {
            if let Some(id) = r.id {
                match self.engine.remove(id) {
                    Ok(()) => self.toasts.push(Level::Success, "rule removed"),
                    Err(e) => self.toasts.push(Level::Error, e.to_string()),
                }
            }
        }
    }

    fn toggle_selected_rule_active(&mut self) {
        let rules = self.engine.snapshot();
        if let Some(r) = rules.get(self.rules_selected) {
            if let Some(id) = r.id {
                // Flipping active requires re-adding for kernel enforcement; simplest is remove + re-add.
                if let Err(e) = self.engine.remove(id) {
                    self.toasts.push(Level::Error, e.to_string());
                    return;
                }
                let mut copy = r.clone();
                copy.id = None;
                copy.active = !r.active;
                if let Err(e) = self.engine.add(copy) {
                    self.toasts.push(Level::Error, e.to_string());
                }
            }
        }
    }

    /// Build candidate rules from history (repeat offenders).
    fn propose_from_history(&mut self) {
        use std::collections::HashMap;
        let mut counts: HashMap<String, (u32, Option<String>)> = HashMap::new();
        for row in &self.history {
            if let Some(ra) = &row.raddr {
                let e = counts.entry(ra.clone()).or_insert((0, row.comm.clone()));
                e.0 += 1;
                if e.1.is_none() {
                    e.1 = row.comm.clone();
                }
            }
        }
        let mut ranked: Vec<_> = counts.into_iter().collect();
        ranked.sort_by(|a, b| b.1 .0.cmp(&a.1 .0));

        let existing = self.rule_index.ip.clone();
        self.proposals = ranked
            .into_iter()
            .filter(|(ip, (c, _))| *c >= 5 && ip.parse::<std::net::IpAddr>().map(|a| !existing.contains_key(&a)).unwrap_or(false))
            .take(10)
            .filter_map(|(ip, (_, comm))| {
                let addr: std::net::IpAddr = ip.parse().ok()?;
                Some(Rule::new_block(RuleScope::Persistent, RuleTarget::Ip(addr), comm))
            })
            .collect();

        if self.proposals.is_empty() {
            self.toasts.push(Level::Info, "no repeat offenders found");
        } else {
            self.modal = Modal::RuleReview;
        }
    }

    fn commit_proposals(&mut self) {
        let mut added = 0usize;
        for p in self.proposals.drain(..).collect::<Vec<_>>() {
            if self.engine.add(p).is_ok() {
                added += 1;
            }
        }
        self.toasts.push(Level::Success, format!("added {added} rule(s)"));
        self.modal = Modal::None;
    }
}

#[derive(Debug, Clone, Copy)]
enum BlockKind {
    Ip,
    IpPort,
    Comm,
    Pid,
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
