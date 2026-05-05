//! SQLite persistence.
//!
//! Schema (see `schema.rs` for the actual DDL):
//!   * `events`   — every connection/open/close/block record
//!   * `rules`    — persisted block rules (active or archived)
//!   * `actions`  — operator action audit trail
//!   * `sessions` — one row per daemon run
//!
//! All writes happen through a single `Store`, wrapping an r2d2 pool so the
//! event sink (fast path) and the TUI (read path) don't contend on a single
//! connection.

pub mod schema;

use std::{
    net::IpAddr,
    path::Path,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::{
    error::{Error, Result},
    rules::{Rule, RuleId, RuleKind, RuleScope, RuleTarget},
};

pub type DbPool = Pool<SqliteConnectionManager>;

#[derive(Clone)]
pub struct Store {
    pool: Arc<DbPool>,
    session_id: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventRow {
    pub id: i64,
    pub session_id: i64,
    pub ts_ms: i64,
    pub kind: String,
    pub protocol: String,
    pub direction: String,
    pub pid: Option<i64>,
    pub uid: Option<i64>,
    pub comm: Option<String>,
    pub laddr: Option<String>,
    pub lport: Option<i64>,
    pub raddr: Option<String>,
    pub rport: Option<i64>,
    pub bytes_sent: i64,
    pub bytes_recv: i64,
    pub domain: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewEvent<'a> {
    pub ts_ms: i64,
    pub kind: &'a str,
    pub protocol: &'a str,
    pub direction: &'a str,
    pub pid: Option<u32>,
    pub uid: Option<u32>,
    pub comm: Option<&'a str>,
    pub laddr: Option<IpAddr>,
    pub lport: Option<u16>,
    pub raddr: Option<IpAddr>,
    pub rport: Option<u16>,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub domain: Option<&'a str>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let manager = SqliteConnectionManager::file(path).with_init(|c| {
            // Runtime pragmas — applied on every new connection.
            c.execute_batch(
                r#"
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=NORMAL;
                PRAGMA foreign_keys=ON;
                PRAGMA busy_timeout=2000;
                "#,
            )
        });
        let pool = Pool::builder().max_size(8).build(manager).map_err(Error::from)?;
        {
            let conn = pool.get()?;
            schema::migrate(&conn)?;
        }
        let session_id = {
            let conn = pool.get()?;
            let now = now_ms();
            conn.execute(
                "INSERT INTO sessions(started_at_ms, pid) VALUES(?1, ?2)",
                params![now, std::process::id() as i64],
            )?;
            conn.last_insert_rowid()
        };
        Ok(Self { pool: Arc::new(pool), session_id })
    }

    pub fn session_id(&self) -> i64 {
        self.session_id
    }

    pub fn close_session(&self) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "UPDATE sessions SET ended_at_ms = ?1 WHERE id = ?2",
            params![now_ms(), self.session_id],
        )?;
        Ok(())
    }

    pub fn insert_event(&self, ev: NewEvent<'_>) -> Result<i64> {
        let conn = self.pool.get()?;
        conn.execute(
            r#"
            INSERT INTO events(
                session_id, ts_ms, kind, protocol, direction,
                pid, uid, comm, laddr, lport, raddr, rport,
                bytes_sent, bytes_recv, domain
            ) VALUES (
                ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15
            )
            "#,
            params![
                self.session_id,
                ev.ts_ms,
                ev.kind,
                ev.protocol,
                ev.direction,
                ev.pid.map(|v| v as i64),
                ev.uid.map(|v| v as i64),
                ev.comm,
                ev.laddr.map(|a| a.to_string()),
                ev.lport.map(|v| v as i64),
                ev.raddr.map(|a| a.to_string()),
                ev.rport.map(|v| v as i64),
                ev.bytes_sent as i64,
                ev.bytes_recv as i64,
                ev.domain,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn log_action(&self, action: &str, details: &str) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "INSERT INTO actions(session_id, ts_ms, action, details) VALUES(?1,?2,?3,?4)",
            params![self.session_id, now_ms(), action, details],
        )?;
        Ok(())
    }

    pub fn recent_events(&self, limit: usize) -> Result<Vec<EventRow>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            r#"
            SELECT id, session_id, ts_ms, kind, protocol, direction, pid, uid, comm,
                   laddr, lport, raddr, rport, bytes_sent, bytes_recv, domain
            FROM events ORDER BY id DESC LIMIT ?1
            "#,
        )?;
        let rows = stmt
            .query_map(params![limit as i64], row_to_event)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    // ---- Rules --------------------------------------------------------

    pub fn upsert_rule(&self, rule: &Rule) -> Result<RuleId> {
        let conn = self.pool.get()?;
        let (target_kind, target_val) = target_columns(&rule.target);
        let kind_s = rule.kind.as_str();
        let scope_s = rule.scope.as_str();
        conn.execute(
            r#"
            INSERT INTO rules(id, kind, scope, target_kind, target_value, note, active, created_at_ms, updated_at_ms)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)
            ON CONFLICT(target_kind, target_value, kind) DO UPDATE SET
              scope         = excluded.scope,
              note          = excluded.note,
              active        = excluded.active,
              updated_at_ms = excluded.updated_at_ms
            "#,
            params![
                rule.id.map(|i| i.0),
                kind_s,
                scope_s,
                target_kind,
                target_val,
                rule.note,
                rule.active as i64,
                rule.created_at_ms,
                now_ms(),
            ],
        )?;
        let id = conn
            .query_row(
                "SELECT id FROM rules WHERE target_kind=?1 AND target_value=?2 AND kind=?3",
                params![target_kind, target_val, kind_s],
                |r| r.get::<_, i64>(0),
            )
            .optional()?;
        Ok(RuleId(id.unwrap_or_else(|| rule.id.map(|i| i.0).unwrap_or(0))))
    }

    pub fn list_rules(&self) -> Result<Vec<Rule>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            r#"
            SELECT id, kind, scope, target_kind, target_value, note, active, created_at_ms
            FROM rules ORDER BY created_at_ms DESC
            "#,
        )?;
        let rows = stmt
            .query_map([], row_to_rule)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn delete_rule(&self, id: RuleId) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute("DELETE FROM rules WHERE id = ?1", params![id.0])?;
        Ok(())
    }

    pub fn set_rule_active(&self, id: RuleId, active: bool) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "UPDATE rules SET active=?1, updated_at_ms=?2 WHERE id=?3",
            params![active as i64, now_ms(), id.0],
        )?;
        Ok(())
    }
}

fn row_to_event(row: &rusqlite::Row<'_>) -> rusqlite::Result<EventRow> {
    Ok(EventRow {
        id: row.get(0)?,
        session_id: row.get(1)?,
        ts_ms: row.get(2)?,
        kind: row.get(3)?,
        protocol: row.get(4)?,
        direction: row.get(5)?,
        pid: row.get(6)?,
        uid: row.get(7)?,
        comm: row.get(8)?,
        laddr: row.get(9)?,
        lport: row.get(10)?,
        raddr: row.get(11)?,
        rport: row.get(12)?,
        bytes_sent: row.get(13)?,
        bytes_recv: row.get(14)?,
        domain: row.get(15)?,
    })
}

fn row_to_rule(row: &rusqlite::Row<'_>) -> rusqlite::Result<Rule> {
    let id: i64 = row.get(0)?;
    let kind: String = row.get(1)?;
    let scope: String = row.get(2)?;
    let target_kind: String = row.get(3)?;
    let target_value: String = row.get(4)?;
    let note: Option<String> = row.get(5)?;
    let active: i64 = row.get(6)?;
    let created_at_ms: i64 = row.get(7)?;
    Ok(Rule {
        id: Some(RuleId(id)),
        kind: RuleKind::parse(&kind).unwrap_or(RuleKind::Block),
        scope: RuleScope::parse(&scope).unwrap_or(RuleScope::Persistent),
        target: RuleTarget::parse(&target_kind, &target_value).unwrap_or(RuleTarget::Ip("0.0.0.0".parse().unwrap())),
        note,
        active: active != 0,
        created_at_ms,
    })
}

fn target_columns(t: &RuleTarget) -> (&'static str, String) {
    match t {
        RuleTarget::Ip(a) => ("ip", a.to_string()),
        RuleTarget::IpPort(a, p) => ("ip_port", format!("{a}:{p}")),
        RuleTarget::Domain(s) => ("domain", s.clone()),
        RuleTarget::ProcName(s) => ("proc_name", s.clone()),
        RuleTarget::Pid(p) => ("pid", p.to_string()),
    }
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
