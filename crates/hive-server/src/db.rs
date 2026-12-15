use anyhow::{Result, ensure};
use hive_crypto::rand::{network_name, random_base62};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Params, params};
use serde::{Serialize, de::DeserializeOwned};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{
    fs::{File, OpenOptions},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use tokio::task::spawn_blocking;

const MIGRATIONS: &[&str] = &["
CREATE TABLE records(bucket TEXT, id TEXT, doc TEXT NOT NULL CHECK(json_valid(doc)), PRIMARY KEY(bucket,id));
CREATE TABLE audit(seq INTEGER PRIMARY KEY, event TEXT NOT NULL);
CREATE TABLE mail(id INTEGER PRIMARY KEY AUTOINCREMENT, sender TEXT, recipient TEXT, expires INTEGER, letter TEXT, client TEXT);
CREATE INDEX delivery ON mail(recipient,expires);
CREATE TABLE metrics(device TEXT, at INTEGER, width INTEGER, cpu REAL, mem REAL, disk REAL, rx REAL, tx REAL, PRIMARY KEY(device,width,at));
CREATE TABLE sessions(hash TEXT PRIMARY KEY, device TEXT, expires INTEGER);
CREATE TABLE challenges(nonce TEXT PRIMARY KEY, key TEXT, expires INTEGER);
CREATE TABLE failures(subject TEXT PRIMARY KEY, attempts INTEGER, banned INTEGER);
CREATE TABLE replay(sender TEXT, nonce TEXT, expires INTEGER, PRIMARY KEY(sender,nonce));
CREATE TABLE retire(credential TEXT PRIMARY KEY, device TEXT, deadline INTEGER, revision INTEGER);
CREATE TABLE holds(id INTEGER PRIMARY KEY AUTOINCREMENT, nonce TEXT UNIQUE, notice TEXT);
CREATE TABLE revocations(issuer TEXT, at INTEGER);
CREATE TABLE notifications(id INTEGER PRIMARY KEY AUTOINCREMENT, doc TEXT);
", "
CREATE TABLE exec_wait(relay INTEGER PRIMARY KEY, sender TEXT NOT NULL, recipient TEXT NOT NULL,
    nonce TEXT NOT NULL, client TEXT NOT NULL, expires INTEGER NOT NULL, UNIQUE(sender,nonce));
CREATE INDEX exec_deadline ON exec_wait(recipient,expires);
", "
ALTER TABLE holds ADD COLUMN at INTEGER;
"];

pub fn private_file(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    #[cfg(unix)]
    opts.mode(0o600);
    Ok(opts.create_new(true).write(true).open(path)?)
}
#[derive(Clone)]
pub struct Db(Arc<Mutex<Connection>>);
impl Db {
    pub async fn open(path: PathBuf, init: bool) -> Result<Self> {
        spawn_blocking(move || {
            if init {
                private_file(&path)?;
            }
            #[cfg(unix)]
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            db.busy_timeout(std::time::Duration::from_secs(5))?;
            db.pragma_update(None, "journal_mode", "WAL")?;
            let tx = db.transaction()?;
            if init {
                tx.execute_batch(
                    "CREATE TABLE schema_version(version INTEGER NOT NULL);
                     INSERT INTO schema_version VALUES (0)",
                )?;
            }
            let version: usize =
                tx.query_row("SELECT version FROM schema_version", [], |r| r.get(0))?;
            ensure!(version <= MIGRATIONS.len());
            for sql in &MIGRATIONS[version..] {
                tx.execute_batch(sql)?;
                tx.execute("UPDATE schema_version SET version=version+1", [])?;
            }
            if init {
                put(&tx, "system", "main", &(network_name(), random_base62(32)))?;
                put(
                    &tx,
                    "system",
                    "audit_head",
                    &(0, hive_proto::audit::AUDIT_GENESIS),
                )?;
            }
            tx.commit()?;
            Ok(Self(Arc::new(Mutex::new(db))))
        })
        .await?
    }
    pub async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let db = self.clone();
        spawn_blocking(move || f(&mut db.0.lock().expect("database lock"))).await?
    }
}
pub fn json<T: Serialize>(v: &T) -> Result<String> {
    Ok(serde_json::to_string(v)?)
}
pub fn query<T: DeserializeOwned>(db: &Connection, sql: &str, args: impl Params) -> Result<Vec<T>> {
    db.prepare(sql)?
        .query_map(args, |row| row.get::<_, String>(0))?
        .map(|r| Ok(serde_json::from_str(&r?)?))
        .collect()
}
pub fn get<T: DeserializeOwned>(db: &Connection, bucket: &str, id: &str) -> Result<Option<T>> {
    let s: Option<String> = db
        .query_row(
            "SELECT doc FROM records WHERE bucket=? AND id=?",
            [bucket, id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(s.map(|v| serde_json::from_str(&v)).transpose()?)
}
pub fn all<T: DeserializeOwned>(db: &Connection, bucket: &str) -> Result<Vec<T>> {
    query(
        db,
        "SELECT doc FROM records WHERE bucket=? ORDER BY id",
        [bucket],
    )
}
pub fn put<T: Serialize>(db: &Connection, bucket: &str, id: &str, v: &T) -> Result<()> {
    db.execute(
        "INSERT OR REPLACE INTO records VALUES(?,?,?)",
        params![bucket, id, json(v)?],
    )?;
    Ok(())
}
