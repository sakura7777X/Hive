//! The agent's local database (`agent.db`): shelf ownership, grants, inbox, invites,
//! private lines, audit. Small, fast queries; called inline under a mutex.

use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension, params};

const MIGRATIONS: &[&str] = &[
    // 1
    "CREATE TABLE files (
        folder TEXT NOT NULL,
        rel_path TEXT NOT NULL,
        owner TEXT NOT NULL,
        size INTEGER NOT NULL,
        sha256 TEXT,
        created_at INTEGER NOT NULL,
        expires_at INTEGER,
        PRIMARY KEY (folder, rel_path)
    );
    CREATE TABLE uploads (
        upload_id TEXT PRIMARY KEY,
        folder TEXT NOT NULL,
        rel_path TEXT NOT NULL,
        owner TEXT NOT NULL,
        size INTEGER NOT NULL,
        sha256 TEXT NOT NULL,
        received INTEGER NOT NULL,
        created_at INTEGER NOT NULL
    );
    CREATE TABLE grants (
        id TEXT PRIMARY KEY,
        grantee TEXT NOT NULL,
        signed TEXT NOT NULL,
        expires_at INTEGER,
        revoked INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
    );
    CREATE TABLE held_grants (
        id TEXT PRIMARY KEY,
        grantor TEXT NOT NULL,
        signed TEXT NOT NULL,
        expires_at INTEGER,
        received_at INTEGER NOT NULL
    );
    CREATE TABLE inbox (
        id TEXT PRIMARY KEY,
        from_dev TEXT NOT NULL,
        signed TEXT NOT NULL,
        state TEXT NOT NULL,
        received_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
    );
    CREATE TABLE outbox (
        id TEXT PRIMARY KEY,
        to_dev TEXT NOT NULL,
        signed TEXT NOT NULL,
        state TEXT NOT NULL,
        sent_at INTEGER NOT NULL
    );
    CREATE TABLE invites (
        id TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        device_id TEXT NOT NULL,
        role TEXT NOT NULL,
        name TEXT NOT NULL,
        secret TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        used INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE clines (
        c TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        assignment TEXT NOT NULL,
        b_ip TEXT NOT NULL,
        c_ip TEXT NOT NULL,
        slot INTEGER NOT NULL,
        credential_id TEXT NOT NULL,
        invite_id TEXT NOT NULL,
        c_chain TEXT,
        state TEXT NOT NULL,
        created_at INTEGER NOT NULL
    );
    CREATE TABLE audit (
        seq INTEGER PRIMARY KEY,
        json TEXT NOT NULL
    );
    CREATE TABLE kv (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );",
    // 2 — private-line road credentials are renewed like the main network's (review F-03)
    "ALTER TABLE clines ADD COLUMN credential_expires INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE clines ADD COLUMN pending_credential_id TEXT;
    ALTER TABLE clines ADD COLUMN c_revision INTEGER NOT NULL DEFAULT 1;
    UPDATE clines SET credential_expires = created_at + 2592000 WHERE credential_expires = 0;",
    // 3 — depot files carry a generation so expiry never removes a fresh replacement (F-09)
    "ALTER TABLE files ADD COLUMN generation INTEGER NOT NULL DEFAULT 0;",
    // 4 — D-24 keeps the line and its revision in assignment, not a pair of pass cards.
    "ALTER TABLE clines DROP COLUMN credential_id;
     ALTER TABLE clines DROP COLUMN credential_expires;
     ALTER TABLE clines DROP COLUMN pending_credential_id;
     ALTER TABLE clines DROP COLUMN c_revision;",
];

/// Thread-safe handle to the database.
#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

impl Store {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> anyhow::Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> anyhow::Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS schema_version (v INTEGER NOT NULL);",
        )?;
        let v: i64 = conn
            .query_row("SELECT v FROM schema_version", [], |r| r.get(0))
            .optional()?
            .unwrap_or(0);
        for (i, m) in MIGRATIONS.iter().enumerate().skip(v as usize) {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(m)?;
            tx.execute("DELETE FROM schema_version", [])?;
            tx.execute(
                "INSERT INTO schema_version (v) VALUES (?1)",
                params![i as i64 + 1],
            )?;
            tx.commit()?;
        }
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Run `f` with the connection.
    pub fn with<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> anyhow::Result<T> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
        Ok(f(&guard)?)
    }

    pub fn kv_get(&self, key: &str) -> anyhow::Result<Option<String>> {
        self.with(|c| {
            c.query_row("SELECT value FROM kv WHERE key = ?1", params![key], |r| {
                r.get(0)
            })
            .optional()
        })
    }

    pub fn kv_set(&self, key: &str, value: &str) -> anyhow::Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO kv (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
            .map(|_| ())
        })
    }

    pub fn kv_remove_if(&self, key: &str, value: &str) -> anyhow::Result<()> {
        self.with(|c| {
            c.execute(
                "DELETE FROM kv WHERE key = ?1 AND value = ?2",
                params![key, value],
            )
            .map(|_| ())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrating_card_columns_preserves_existing_lines() {
        let db = Connection::open_in_memory().unwrap();
        for migration in &MIGRATIONS[..3] {
            db.execute_batch(migration).unwrap();
        }
        db.execute_batch("CREATE TABLE schema_version (v INTEGER NOT NULL);
            INSERT INTO schema_version VALUES (3);
            INSERT INTO clines (c,name,assignment,b_ip,c_ip,slot,credential_id,invite_id,state,created_at)
            VALUES ('child','child','saved','a','b',1,'old','id','active',0);").unwrap();
        let store = Store::init(db).unwrap();
        let assignment: String = store
            .with(|db| {
                db.query_row(
                    "SELECT assignment FROM clines WHERE c='child' AND state='active'",
                    [],
                    |r| r.get(0),
                )
            })
            .unwrap();
        assert_eq!(assignment, "saved");
    }

    #[test]
    fn migrates_and_kv() {
        let s = Store::open_in_memory().unwrap();
        assert_eq!(s.kv_get("a").unwrap(), None);
        s.kv_set("a", "1").unwrap();
        s.kv_set("a", "2").unwrap();
        assert_eq!(s.kv_get("a").unwrap().as_deref(), Some("2"));
        let n: i64 = s
            .with(|c| c.query_row("SELECT count(*) FROM files", [], |r| r.get(0)))
            .unwrap();
        assert_eq!(n, 0);
    }
}
