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
    // (D-24 no longer uses the `clines` card columns, but keeps them: an automatic rollback
    // restores the previous binary, not the database, and that binary still reads and
    // writes them (review G-04). New lines fill them so the old code never renews a card.)
];

/// Thread-safe handle to the database.
#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

impl Store {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let conn = Connection::open(path)?;
        let store = Self::init(conn)?;
        // Owner-only, like the keys: SQLite creates these with the process umask (0644 on
        // the real servers). The state directory is 0700 too; this is the second fence.
        #[cfg(unix)]
        for suffix in ["", "-wal", "-shm"] {
            use std::os::unix::fs::PermissionsExt;
            let mut file = path.as_os_str().to_owned();
            file.push(suffix);
            let _ = std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600));
        }
        Ok(store)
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

    /// Note that the command in letter `id` starts now. `false`: it already did, perhaps
    /// before a restart that also wiped the replay cache. Notes are kept longer than any
    /// letter can live.
    pub fn command_starts(&self, id: &str, now: i64) -> anyhow::Result<bool> {
        self.with(|c| {
            c.execute(
                "DELETE FROM kv WHERE key LIKE 'command:%' AND CAST(value AS INTEGER) < ?1",
                params![now - 2 * hive_proto::limits::ENVELOPE_MAX_TTL_SECS],
            )?;
            c.execute(
                "INSERT INTO kv (key, value) VALUES ('command:' || ?1, ?2) ON CONFLICT(key) DO NOTHING",
                params![id, now.to_string()],
            )
            .map(|n| n == 1)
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

    #[cfg(unix)]
    #[test]
    fn the_database_is_readable_by_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let path = dir.path().join("agent.db");
        let store = Store::open(&path).unwrap();
        store.kv_set("k", "v").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn a_started_command_is_remembered_until_its_letter_cannot_arrive_any_more() {
        let s = Store::open_in_memory().unwrap();
        s.kv_set("settings", "5").unwrap();
        assert!(s.command_starts("one", 1000).unwrap());
        assert!(!s.command_starts("one", 1900).unwrap());
        assert!(s.command_starts("two", 5000).unwrap());
        assert!(s.command_starts("one", 5000).unwrap(), "cleaned up by now");
        assert_eq!(s.kv_get("settings").unwrap().as_deref(), Some("5"));
    }

    #[test]
    fn legacy_card_columns_stay_for_a_rolled_back_agent() {
        // The previous agent (D-23) still selects and updates these columns (review G-04).
        let s = Store::open_in_memory().unwrap();
        s.with(|db| {
            db.prepare(
                "SELECT credential_id, credential_expires, pending_credential_id, c_revision FROM clines",
            )
            .map(|_| ())
        })
        .unwrap();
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
