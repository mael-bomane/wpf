//! Schema + migrations.
//!
//! Each migration is an idempotent `CREATE ... IF NOT EXISTS`; schema_version
//! tracks the highest applied version for later destructive migrations.

use rusqlite::{params, Connection};

use crate::error::Result;

const MIGRATIONS: &[(u32, &str)] = &[
    (
        1,
        r#"
        CREATE TABLE IF NOT EXISTS schema_version (
            version INTEGER PRIMARY KEY,
            applied_at_ms INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            started_at_ms INTEGER NOT NULL,
            ended_at_ms   INTEGER,
            pid           INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS events (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
            ts_ms      INTEGER NOT NULL,
            kind       TEXT    NOT NULL,   -- connect|close|blocked
            protocol   TEXT    NOT NULL,   -- tcp|udp|other
            direction  TEXT    NOT NULL,   -- in|out|unknown
            pid        INTEGER,
            uid        INTEGER,
            comm       TEXT,
            laddr      TEXT,
            lport      INTEGER,
            raddr      TEXT,
            rport      INTEGER,
            bytes_sent INTEGER NOT NULL DEFAULT 0,
            bytes_recv INTEGER NOT NULL DEFAULT 0,
            domain     TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_events_ts    ON events(ts_ms);
        CREATE INDEX IF NOT EXISTS idx_events_raddr ON events(raddr);
        CREATE INDEX IF NOT EXISTS idx_events_comm  ON events(comm);

        CREATE TABLE IF NOT EXISTS rules (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            kind          TEXT    NOT NULL,   -- block|allow
            scope         TEXT    NOT NULL,   -- session|persistent
            target_kind   TEXT    NOT NULL,   -- ip|ip_port|domain|proc_name|pid
            target_value  TEXT    NOT NULL,
            note          TEXT,
            active        INTEGER NOT NULL DEFAULT 1,
            created_at_ms INTEGER NOT NULL,
            updated_at_ms INTEGER NOT NULL,
            UNIQUE(target_kind, target_value, kind)
        );
        CREATE INDEX IF NOT EXISTS idx_rules_active ON rules(active);

        CREATE TABLE IF NOT EXISTS actions (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
            ts_ms      INTEGER NOT NULL,
            action     TEXT    NOT NULL,
            details    TEXT    NOT NULL
        );
        "#,
    ),
];

pub fn migrate(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_version(version INTEGER PRIMARY KEY, applied_at_ms INTEGER NOT NULL);",
    )?;
    let current: i64 = conn
        .query_row("SELECT COALESCE(MAX(version), 0) FROM schema_version", [], |r| r.get(0))
        .unwrap_or(0);
    for (v, ddl) in MIGRATIONS {
        if (*v as i64) <= current {
            continue;
        }
        conn.execute_batch(ddl)?;
        conn.execute(
            "INSERT INTO schema_version(version, applied_at_ms) VALUES(?1, ?2)",
            params![*v as i64, crate::store::now_ms()],
        )?;
    }
    Ok(())
}
