//! Shelves (plan §10): Public on X/A/B, Clients/<c> on B, Inbox on C, the depot on D,
//! and absolute paths for full access.
//!
//! Safety rules (铁律 9): names are sanitized, nothing received is ever executed, uploads
//! never overwrite someone else's file (rename to `name (2).ext`), only the uploader may
//! delete (except where the policy says otherwise), per-sender quotas, Windows files get
//! the "from the internet" mark.

use std::hash::{BuildHasher, RandomState};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use hive_proto::DeviceId;
use hive_proto::files::{FileEntry, FileOwner, Folder, PutResult, Quota};
use hive_proto::ids::Role;
use hive_proto::limits;
use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use crate::paths::Paths;
use crate::store::Store;

#[derive(Debug, thiserror::Error)]
pub enum FileError {
    #[error("not found")]
    NotFound,
    #[error("invalid path: {0}")]
    InvalidPath(String),
    #[error("this folder does not exist on this device")]
    NoSuchFolder,
    #[error("only the person who put a file here may delete it")]
    NotOwner,
    #[error("quota exceeded ({used} of {limit} bytes)")]
    Quota { used: u64, limit: u64 },
    #[error("upload does not match its declared size or hash")]
    Mismatch,
    #[error("file too large")]
    TooLarge,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("db: {0}")]
    Db(#[from] anyhow::Error),
}

impl FileError {
    pub fn code(&self) -> hive_proto::envelope::ErrorCode {
        use hive_proto::envelope::ErrorCode as E;
        match self {
            FileError::NotFound => E::NotFound,
            FileError::InvalidPath(_) | FileError::NoSuchFolder | FileError::Mismatch => E::Invalid,
            FileError::NotOwner => E::Forbidden,
            FileError::Quota { .. } => E::QuotaExceeded,
            FileError::TooLarge => E::TooLarge,
            FileError::Io(_) | FileError::Db(_) => E::Internal,
        }
    }
}

/// A resolved folder on this machine.
#[derive(Clone, Debug)]
pub struct FolderSpec {
    /// Key used in the ownership table (`public`, `depot`, `client:<c>`, `inbox`, `path`).
    pub key: String,
    pub root: PathBuf,
    /// Per-sender quota, if any.
    pub quota: Option<u64>,
    /// Depot entries expire.
    pub retention: Option<i64>,
}

pub struct Shelves {
    paths: Paths,
    store: Store,
    hash: RandomState,
    paths_in_use: [Mutex<()>; 64],
    quota_writers: [Mutex<()>; 64],
}

/// (owner, sha256, expires_at) from the ownership table.
type OwnerRow = (String, Option<String>, Option<i64>);

const WINDOWS_RESERVED: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// File systems cap a single path component at 255 bytes. Existing files created by older
/// versions (up to 255 bytes on disk) must stay listable, readable, and deletable.
const MAX_EXISTING_NAME_BYTES: usize = 255;
/// Newly created names (uploads, numbered names, and temp upload files) are capped at 200
/// UTF-8 bytes.
const MAX_NEW_NAME_BYTES: usize = 200;

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn defuse_reserved(name: &str) -> String {
    let stem = name.split('.').next().unwrap_or("").to_ascii_lowercase();
    if WINDOWS_RESERVED.contains(&stem.as_str()) {
        format!("_{name}")
    } else {
        name.to_string()
    }
}

fn fit_once(file: &str, suffix: &str, max_bytes: usize) -> String {
    let (stem, ext) = match file.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, Some(e)),
        _ => (file, None),
    };
    let full = match ext {
        Some(e) => format!("{stem}{suffix}.{e}"),
        None => format!("{stem}{suffix}"),
    };
    if full.len() <= max_bytes {
        return full;
    }
    let avail = max_bytes.saturating_sub(suffix.len());
    if let Some(e) = ext {
        let min_stem = stem.chars().next().map(char::len_utf8).unwrap_or(0);
        // Preserve the full extension whenever at least one stem character still fits.
        if min_stem + 1 + e.len() <= avail {
            let short_stem = truncate_utf8(stem, avail - 1 - e.len());
            return format!("{short_stem}{suffix}.{e}");
        }
        // Extension itself exceeds the budget: keep one stem char and as much extension as fits.
        let short_stem = &stem[..min_stem];
        let ext_budget = avail.saturating_sub(min_stem + 1);
        let short_ext = truncate_utf8(e, ext_budget).trim_end_matches(['.', ' ']);
        if !short_ext.is_empty() {
            return format!("{short_stem}{suffix}.{short_ext}");
        }
    }
    let mut short_stem = truncate_utf8(stem, avail);
    if suffix.is_empty() {
        short_stem = short_stem.trim_end_matches(['.', ' ']);
        if short_stem.is_empty() {
            short_stem = "_";
        }
    }
    format!("{short_stem}{suffix}")
}

/// Fit a single file name together with an optional numbering suffix and Windows reserved-name
/// prefix into `max_bytes` UTF-8 bytes without splitting any character.
fn fit_file_name(file: &str, suffix: &str, max_bytes: usize) -> String {
    let mut name = defuse_reserved(file);
    loop {
        let candidate = fit_once(&name, suffix, max_bytes);
        let first_part = candidate
            .split('.')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if WINDOWS_RESERVED.contains(&first_part.as_str()) {
            name = format!("_{name}");
            continue;
        }
        return candidate;
    }
}

/// Build a temporary upload file name (`<prefix>.<nonce>.hive-part`) capped at 200 UTF-8 bytes.
fn temp_file_name(file_name: &str, nonce: &str) -> String {
    let suffix = format!(".{nonce}.hive-part");
    let budget = MAX_NEW_NAME_BYTES.saturating_sub(suffix.len());
    let prefix = truncate_utf8(file_name, budget);
    if prefix.is_empty() {
        format!("tmp{suffix}")
    } else {
        format!("{prefix}{suffix}")
    }
}

fn sanitize_rel_parts(rel: &str) -> Result<Vec<String>, FileError> {
    let mut parts = Vec::new();
    for raw in rel.split(['/', '\\']) {
        if raw.is_empty() || raw == "." {
            continue;
        }
        if raw == ".." {
            return Err(FileError::InvalidPath("'..' is not allowed".into()));
        }
        if raw.contains(':') {
            return Err(FileError::InvalidPath("':' is not allowed".into()));
        }
        if raw
            .chars()
            .any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return Err(FileError::InvalidPath("forbidden character".into()));
        }
        let trimmed = raw.trim_end_matches(['.', ' ']).trim_start();
        if trimmed.is_empty() {
            return Err(FileError::InvalidPath("empty name".into()));
        }
        parts.push(trimmed.to_string());
    }
    if parts.len() > 16 {
        return Err(FileError::InvalidPath("too deep".into()));
    }
    Ok(parts)
}

/// Normalize a relative path inside a folder for accessing existing files: `/`-separated,
/// no `..`, no absolute parts, no drive letters or alternate data streams, no control
/// characters, Windows reserved names defused. Allows up to the 255-byte filesystem cap
/// so files created by older versions remain listable, readable, and deletable.
pub fn sanitize_rel(rel: &str) -> Result<String, FileError> {
    let mut parts = Vec::new();
    for trimmed in sanitize_rel_parts(rel)? {
        let safe = defuse_reserved(&trimmed);
        if safe.len() > MAX_EXISTING_NAME_BYTES {
            return Err(FileError::InvalidPath("name too long".into()));
        }
        parts.push(safe);
    }
    Ok(parts.join("/"))
}

/// Normalize a relative path for newly created files: enforces all path safety checks and
/// caps every component at 200 UTF-8 bytes (accounting for reserved-name rewriting on the
/// file name).
pub fn sanitize_new_rel(rel: &str) -> Result<String, FileError> {
    let raw_parts = sanitize_rel_parts(rel)?;
    let last = raw_parts.len().saturating_sub(1);
    let mut parts = Vec::with_capacity(raw_parts.len());
    for (idx, trimmed) in raw_parts.into_iter().enumerate() {
        if trimmed.len() > MAX_NEW_NAME_BYTES {
            return Err(FileError::InvalidPath("name too long".into()));
        }
        let safe = if idx == last {
            fit_file_name(&trimmed, "", MAX_NEW_NAME_BYTES)
        } else {
            let s = defuse_reserved(&trimmed);
            if s.len() > MAX_NEW_NAME_BYTES {
                return Err(FileError::InvalidPath("name too long".into()));
            }
            s
        };
        parts.push(safe);
    }
    Ok(parts.join("/"))
}

/// `report.pdf` → `report (2).pdf`, `report (2).pdf` → `report (3).pdf`.
/// Keeps the numbered file name within 200 UTF-8 bytes by truncating the stem on a full
/// character boundary while preserving the extension whenever possible.
pub fn numbered(name: &str, n: u32) -> String {
    let (dir, file) = match name.rsplit_once('/') {
        Some((d, f)) => (Some(d), f),
        None => (None, name),
    };
    let suffix = format!(" ({n})");
    let new = fit_file_name(file, &suffix, MAX_NEW_NAME_BYTES);
    match dir {
        Some(d) => format!("{d}/{new}"),
        None => new,
    }
}

impl Shelves {
    pub fn new(paths: Paths, store: Store) -> Self {
        Self {
            paths,
            store,
            hash: RandomState::new(),
            paths_in_use: std::array::from_fn(|_| Mutex::new(())),
            quota_writers: std::array::from_fn(|_| Mutex::new(())),
        }
    }

    // Fixed stripes keep lock memory bounded. Never lock while streaming an upload.
    fn path_lock(&self, path: &Path) -> &Mutex<()> {
        &self.paths_in_use[self.hash.hash_one(path) as usize % self.paths_in_use.len()]
    }

    /// Map a wire folder to a directory on this machine (only folders this role has).
    pub fn folder(&self, folder: &Folder, my_role: Role) -> Result<FolderSpec, FileError> {
        if !hive_proto::policy::folder_exists_on(folder, my_role) {
            return Err(FileError::NoSuchFolder);
        }
        Ok(match folder {
            Folder::Public => FolderSpec {
                key: "public".into(),
                root: self.paths.shelves.join("Public"),
                quota: Some(limits::QUOTA_PUBLIC_PER_SENDER),
                retention: None,
            },
            Folder::Client { c } => FolderSpec {
                key: format!("client:{c}"),
                root: self.paths.shelves.join("Clients").join(c.as_str()),
                quota: Some(limits::QUOTA_CLIENT_FOLDER),
                retention: None,
            },
            Folder::Inbox => FolderSpec {
                key: "inbox".into(),
                root: self.paths.shelves.join("Inbox"),
                quota: None,
                retention: None,
            },
            Folder::Depot => FolderSpec {
                key: "depot".into(),
                root: self.paths.depot.clone(),
                quota: Some(limits::QUOTA_DEPOT_PER_SENDER),
                retention: Some(limits::DEPOT_RETENTION_SECS),
            },
            Folder::Path => FolderSpec {
                key: "path".into(),
                root: PathBuf::new(),
                quota: None,
                retention: None,
            },
        })
    }

    /// Absolute path for `rel` inside `spec`. For `Folder::Path`, `rel` must be absolute.
    pub fn resolve(&self, spec: &FolderSpec, rel: &str) -> Result<(PathBuf, String), FileError> {
        self.resolve_with(spec, rel, sanitize_rel)
    }

    fn resolve_new(&self, spec: &FolderSpec, rel: &str) -> Result<(PathBuf, String), FileError> {
        self.resolve_with(spec, rel, sanitize_new_rel)
    }

    fn resolve_with(
        &self,
        spec: &FolderSpec,
        rel: &str,
        sanitize: fn(&str) -> Result<String, FileError>,
    ) -> Result<(PathBuf, String), FileError> {
        if spec.key == "path" {
            let p = PathBuf::from(rel);
            if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
                return Err(FileError::InvalidPath(
                    "full-access paths must be absolute".into(),
                ));
            }
            return Ok((p, rel.to_string()));
        }
        let clean = sanitize(rel)?;
        std::fs::create_dir_all(&spec.root)?;
        let abs = if clean.is_empty() {
            spec.root.clone()
        } else {
            spec.root.join(&clean)
        };
        Ok((abs, clean))
    }

    fn owner_of(&self, key: &str, rel: &str) -> anyhow::Result<Option<OwnerRow>> {
        self.store.with(|c| {
            c.query_row(
                "SELECT owner, sha256, expires_at FROM files WHERE folder = ?1 AND rel_path = ?2",
                params![key, rel],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
        })
    }

    /// Bytes `owner` currently has in this folder.
    pub fn usage(&self, key: &str, owner: &DeviceId) -> u64 {
        self.store
            .with(|c| {
                c.query_row(
                    "SELECT COALESCE(SUM(size), 0) FROM files WHERE folder = ?1 AND owner = ?2",
                    params![key, owner.as_str()],
                    |r| r.get::<_, i64>(0),
                )
            })
            .unwrap_or(0) as u64
    }

    pub fn quota(&self, spec: &FolderSpec, owner: &DeviceId) -> Option<Quota> {
        spec.quota.map(|limit| Quota {
            used: self.usage(&spec.key, owner),
            limit,
        })
    }

    pub fn list(
        &self,
        spec: &FolderSpec,
        rel: &str,
        caller: &DeviceId,
    ) -> Result<Vec<FileEntry>, FileError> {
        let (dir, clean) = self.resolve(spec, rel)?;
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(e.into()),
        };
        let mut out = Vec::new();
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.ends_with(".hive-part") {
                continue;
            }
            let meta = match e.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            let rel_path = if spec.key == "path" {
                e.path().to_string_lossy().into_owned()
            } else if clean.is_empty() {
                name.clone()
            } else {
                format!("{clean}/{name}")
            };
            let rec = if spec.key == "path" {
                None
            } else {
                self.owner_of(&spec.key, &rel_path)?
            };
            let owner = match &rec {
                Some((o, _, _)) if o != "local" => DeviceId::parse(o)
                    .map(|id| FileOwner::Device { id })
                    .unwrap_or(FileOwner::Local),
                _ => FileOwner::Local,
            };
            let mine = matches!(&owner, FileOwner::Device { id } if id == caller);
            out.push(FileEntry {
                path: rel_path,
                is_dir: meta.is_dir(),
                size: if meta.is_dir() { 0 } else { meta.len() },
                modified: meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0),
                sha256: rec.as_ref().and_then(|r| r.1.clone()),
                owner,
                mine,
                expires_at: rec.and_then(|r| r.2),
            });
        }
        out.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then(a.path.cmp(&b.path)));
        Ok(out)
    }

    /// Open a file for reading from `offset`. Returns the file and its total size.
    pub async fn open(
        &self,
        spec: &FolderSpec,
        rel: &str,
        offset: u64,
    ) -> Result<(tokio::fs::File, u64), FileError> {
        let (abs, _) = self.resolve(spec, rel)?;
        let meta = tokio::fs::metadata(&abs)
            .await
            .map_err(|_| FileError::NotFound)?;
        if !meta.is_file() {
            return Err(FileError::NotFound);
        }
        let mut f = tokio::fs::File::open(&abs).await?;
        if offset > 0 {
            use tokio::io::AsyncSeekExt;
            f.seek(std::io::SeekFrom::Start(offset.min(meta.len())))
                .await?;
        }
        Ok((f, meta.len()))
    }

    fn check_quota(
        &self,
        spec: &FolderSpec,
        owner: &DeviceId,
        dest: &str,
        size: u64,
    ) -> Result<(), FileError> {
        let Some(limit) = spec.quota else {
            return Ok(());
        };
        let (used, replaced): (i64, i64) = self.store.with(|c| {
            c.query_row(
                "SELECT COALESCE(SUM(size),0), COALESCE(SUM(size) FILTER (WHERE rel_path=?3),0)
                 FROM files WHERE folder=?1 AND owner=?2",
                params![spec.key, owner.as_str(), dest],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
        })?;
        if ((used - replaced) as u64).saturating_add(size) > limit {
            return Err(FileError::Quota {
                used: used as u64,
                limit,
            });
        }
        Ok(())
    }

    /// Receive a file. Never overwrites a file owned by someone else; overwrites the
    /// uploader's own file of the same name.
    #[allow(clippy::too_many_arguments)]
    pub async fn put<R: AsyncRead + Unpin>(
        &self,
        spec: &FolderSpec,
        rel: &str,
        size: u64,
        sha256: &str,
        owner: &DeviceId,
        mut body: R,
        mark_from_network: bool,
        now: i64,
    ) -> Result<PutResult, FileError> {
        let (_, clean) = self.resolve_new(spec, rel)?;
        if clean.is_empty() && spec.key != "path" {
            return Err(FileError::InvalidPath("missing file name".into()));
        }
        // Pick the final name.
        let mut final_rel = clean.clone();
        if spec.key != "path" {
            let mut n = 2;
            loop {
                let (abs, _) = self.resolve_new(spec, &final_rel)?;
                let rec = self.owner_of(&spec.key, &final_rel)?;
                let taken_by_other = match &rec {
                    Some((o, _, _)) => o != owner.as_str(),
                    None => abs.exists(),
                };
                if !taken_by_other {
                    break;
                }
                final_rel = numbered(&clean, n);
                n += 1;
                if n > 999 {
                    return Err(FileError::InvalidPath(
                        "too many files with this name".into(),
                    ));
                }
            }
        }
        let (abs, _) = self.resolve_new(spec, &final_rel)?;
        self.check_quota(spec, owner, &final_rel, size)?;
        if let Some(parent) = abs.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let tmp = abs.with_file_name(temp_file_name(
            &abs.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            &hive_crypto::rand::random_hex(8),
        ));
        let result = async {
            let mut out = tokio::fs::File::create(&tmp).await?;
            let mut hasher = Sha256::new();
            let mut total: u64 = 0;
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = body.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                total += n as u64;
                if total > size {
                    return Err(FileError::Mismatch);
                }
                hasher.update(&buf[..n]);
                out.write_all(&buf[..n]).await?;
            }
            out.flush().await?;
            out.sync_all().await?;
            drop(out);
            let got = hex::encode(hasher.finalize());
            if total != size || !got.eq_ignore_ascii_case(sha256) {
                return Err(FileError::Mismatch);
            }
            Ok(got)
        }
        .await;
        let got = match result {
            Ok(h) => h,
            Err(e) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                return Err(e);
            }
        };
        let _guard = self.path_lock(&abs).lock().unwrap();
        // Another upload may have finished while we streamed. Serialize final quota
        // checks for the same sender across paths until the ownership upsert.
        let _quota = spec.quota.map(|_| {
            let index = self.hash.hash_one(owner) as usize % self.quota_writers.len();
            self.quota_writers[index].lock().unwrap()
        });
        let publish = || -> Result<(), FileError> {
            if spec.key != "path" {
                match self.owner_of(&spec.key, &final_rel)? {
                    Some((o, _, _)) if o == owner.as_str() => {}
                    None if !abs.try_exists()? => {}
                    _ => return Err(FileError::NotOwner),
                }
            }
            self.check_quota(spec, owner, &final_rel, size)?;
            Ok(std::fs::rename(&tmp, &abs)?)
        };
        if let Err(e) = publish() {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        if mark_from_network {
            mark_from_internet(&abs);
        }
        if spec.key != "path" {
            let expires = spec.retention.map(|r| now + r);
            self.store.with(|c| {
                c.execute(
                    "INSERT INTO files (folder, rel_path, owner, size, sha256, created_at, expires_at, generation)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, random())
                     ON CONFLICT(folder, rel_path) DO UPDATE SET owner = excluded.owner, size = excluded.size,
                       sha256 = excluded.sha256, created_at = excluded.created_at, expires_at = excluded.expires_at,
                       generation = excluded.generation",
                    params![spec.key, final_rel, owner.as_str(), size as i64, got, now, expires],
                )
                .map(|_| ())
            })?;
        }
        Ok(PutResult {
            path: final_rel,
            size,
            sha256: got,
            partial: false,
        })
    }

    /// Delete one entry. `any_owner` = the caller may delete files put by others
    /// (C inbox for its B, depot admin, full access).
    pub fn delete(
        &self,
        spec: &FolderSpec,
        rel: &str,
        caller: &DeviceId,
        any_owner: bool,
    ) -> Result<(), FileError> {
        let (abs, clean) = self.resolve(spec, rel)?;
        if clean.is_empty() {
            return Err(FileError::InvalidPath(
                "cannot delete the folder itself".into(),
            ));
        }
        let _guard = self.path_lock(&abs).lock().unwrap();
        if !any_owner {
            match self.owner_of(&spec.key, &clean)? {
                Some((o, _, _)) if o == caller.as_str() => {}
                _ => return Err(FileError::NotOwner),
            }
        }
        let meta = std::fs::symlink_metadata(&abs).map_err(|_| FileError::NotFound)?;
        if meta.is_dir() {
            std::fs::remove_dir_all(&abs)?;
        } else {
            std::fs::remove_file(&abs)?;
        }
        if spec.key != "path" {
            self.store.with(|c| {
                c.execute(
                    "DELETE FROM files WHERE folder = ?1 AND (rel_path = ?2 OR rel_path LIKE ?3)",
                    params![spec.key, clean, format!("{clean}/%")],
                )
                .map(|_| ())
            })?;
        }
        Ok(())
    }

    /// Was this file put by `caller`? (Used to pick the depot delete capability.)
    pub fn is_owner(&self, spec: &FolderSpec, rel: &str, caller: &DeviceId) -> bool {
        sanitize_rel(rel)
            .ok()
            .and_then(|clean| self.owner_of(&spec.key, &clean).ok().flatten())
            .is_some_and(|(o, _, _)| o == caller.as_str())
    }

    /// Remove expired depot files (plan §10.5).
    pub fn clean_expired(&self, now: i64) -> usize {
        self.remove_expired(self.expired(now), now)
    }

    fn expired(&self, now: i64) -> Vec<(String, i64)> {
        self
            .store
            .with(|c| {
                let mut st = c.prepare("SELECT rel_path, generation FROM files WHERE folder='depot' AND expires_at < ?1")?;
                let rows = st.query_map(params![now], |r| Ok((r.get(0)?, r.get(1)?)))?;
                Ok(rows.filter_map(|r| r.ok()).collect())
            })
            .unwrap_or_default()
    }

    fn remove_expired(&self, expired: Vec<(String, i64)>, now: i64) -> usize {
        let mut n = 0;
        for (rel, generation) in expired {
            let path = self.paths.depot.join(&rel);
            let _guard = self.path_lock(&path).lock().unwrap();
            let current = self.store.with(|c| {
                c.query_row("SELECT generation FROM files WHERE folder='depot' AND rel_path=? AND expires_at < ?",
                    params![rel, now], |row| row.get::<_, i64>(0)).optional()
            });
            if !matches!(current, Ok(Some(g)) if g == generation) {
                continue;
            }
            let removed = match std::fs::remove_file(path) {
                Ok(()) => true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(_) => continue,
            };
            let deleted = self.store.with(|c| {
                c.execute(
                    "DELETE FROM files WHERE folder='depot' AND rel_path=? AND generation=?",
                    params![rel, generation],
                )
            });
            if removed && matches!(deleted, Ok(1)) {
                n += 1;
            }
        }
        n
    }

    /// Create the folders this role has, so the owner sees them right after install.
    pub fn ensure_layout(&self, role: Role) {
        if role.has_public_shelf() {
            let _ = std::fs::create_dir_all(self.paths.shelves.join("Public"));
        }
        match role {
            Role::B => {
                let _ = std::fs::create_dir_all(self.paths.shelves.join("Clients"));
            }
            Role::C => {
                let _ = std::fs::create_dir_all(self.paths.shelves.join("Inbox"));
            }
            Role::D => {
                let _ = std::fs::create_dir_all(&self.paths.depot);
            }
            _ => {}
        }
    }
}

/// Windows: add the Mark-of-the-Web so the system never runs a received file silently.
fn mark_from_internet(path: &Path) {
    #[cfg(windows)]
    {
        let mut ads = path.as_os_str().to_owned();
        ads.push(":Zone.Identifier");
        let _ = std::fs::write(PathBuf::from(ads), "[ZoneTransfer]\r\nZoneId=3\r\n");
    }
    #[cfg(not(windows))]
    {
        let _ = path;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AgentConfig;

    fn shelves() -> (tempfile::TempDir, Shelves) {
        let dir = tempfile::tempdir().unwrap();
        let cfg = AgentConfig {
            state_dir: Some(dir.path().to_path_buf()),
            depot_dir: Some(dir.path().join("depot")),
            ..Default::default()
        };
        let paths = Paths::resolve(&cfg);
        paths.prepare().unwrap();
        (dir, Shelves::new(paths, Store::open_in_memory().unwrap()))
    }

    fn sha(data: &[u8]) -> String {
        hex::encode(Sha256::digest(data))
    }

    #[test]
    fn sanitizing() {
        assert_eq!(sanitize_rel("a/b.txt").unwrap(), "a/b.txt");
        assert_eq!(sanitize_rel("\\a\\.\\b.txt").unwrap(), "a/b.txt");
        assert_eq!(sanitize_rel("CON.txt").unwrap(), "_CON.txt");
        assert_eq!(sanitize_rel("name. . ").unwrap(), "name");
        for bad in [
            "../x",
            "a/../../x",
            "C:\\x",
            "x:stream",
            "a\u{0}b",
            "a|b",
            "..",
            "a/  /b",
        ] {
            assert!(sanitize_rel(bad).is_err(), "{bad:?}");
        }
        assert_eq!(sanitize_rel("").unwrap(), "");
        // New-file cap counts UTF-8 bytes: 66 Chinese chars + ".t" (200 bytes) fit, 67 do not.
        let fits = format!("{}.t", "报".repeat(66));
        assert_eq!(sanitize_new_rel(&fits).unwrap(), fits);
        assert!(sanitize_new_rel(&format!("{}.t", "报".repeat(67))).is_err());
        assert!(sanitize_new_rel(&"a".repeat(201)).is_err());
        // Reserved-name rewrite that would cross 200 bytes is fitted back to <= 200 bytes.
        let long_reserved = format!("CON.{}", "a".repeat(196));
        assert_eq!(long_reserved.len(), 200);
        let safe_reserved = sanitize_new_rel(&long_reserved).unwrap();
        assert!(safe_reserved.starts_with('_'));
        assert!(safe_reserved.len() <= MAX_NEW_NAME_BYTES);
        // Existing-file cap follows the 255-byte filesystem limit (legacy files stay accessible).
        let legacy = format!("{}.txt", "报".repeat(70));
        assert_eq!(legacy.len(), 214);
        assert_eq!(sanitize_rel(&legacy).unwrap(), legacy);
        assert_eq!(sanitize_rel(&"a".repeat(255)).unwrap().len(), 255);
        assert!(sanitize_rel(&"a".repeat(256)).is_err());
        assert_eq!(numbered("report.pdf", 2), "report (2).pdf");
        assert_eq!(numbered("dir/noext", 3), "dir/noext (3)");
        assert_eq!(numbered(".bashrc", 2), ".bashrc (2)");
    }

    #[test]
    fn truncation_preserves_utf8_boundaries_and_caps_temp_names() {
        // 3-byte Chinese characters and 4-byte emoji never get split mid-character.
        let chinese = format!("{}.txt", "报".repeat(66));
        let num_cn = numbered(&chinese, 2);
        assert!(num_cn.len() <= MAX_NEW_NAME_BYTES);
        assert!(num_cn.ends_with(" (2).txt"));
        assert_eq!(num_cn, format!("{} (2).txt", "报".repeat(64)));

        let emoji = format!("{}.bin", "🎉".repeat(49)); // 196 + 4 = 200 bytes
        assert_eq!(emoji.len(), 200);
        let num_emoji = numbered(&emoji, 12); // " (12)" = 5 bytes -> stem budget 191 -> 47*4=188
        assert!(num_emoji.len() <= MAX_NEW_NAME_BYTES);
        assert!(num_emoji.ends_with(" (12).bin"));
        assert_eq!(num_emoji, format!("{} (12).bin", "🎉".repeat(47)));

        // Huge extension still fits within 200 bytes without breaking UTF-8.
        let huge_ext = format!("a.{}", "报".repeat(66)); // 2 + 198 = 200 bytes
        let num_ext = numbered(&huge_ext, 2);
        assert!(num_ext.len() <= MAX_NEW_NAME_BYTES);
        assert!(num_ext.contains(" (2)."));

        // Temp file name stays within 200 bytes and keeps the .hive-part suffix.
        let tmp = temp_file_name(&chinese, "deadbeef");
        assert!(tmp.len() <= MAX_NEW_NAME_BYTES);
        assert!(tmp.ends_with(".deadbeef.hive-part"));
    }

    #[tokio::test]
    async fn legacy_214_byte_chinese_file_can_be_listed_read_and_deleted() {
        let (_d, s) = shelves();
        let spec = s.folder(&Folder::Public, Role::B).unwrap();
        std::fs::create_dir_all(&spec.root).unwrap();
        let alice = DeviceId::parse("alice-01").unwrap();
        let bob = DeviceId::parse("bob-01").unwrap();
        let legacy_name = format!("{}.txt", "报".repeat(70));
        assert_eq!(legacy_name.len(), 214);
        let payload = b"legacy chinese file payload";
        std::fs::write(spec.root.join(&legacy_name), payload).unwrap();

        // Listed directly from disk.
        let entries = s.list(&spec, "", &alice).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, legacy_name);

        // Readable via open().
        let (mut f, len) = s.open(&spec, &legacy_name, 0).await.unwrap();
        assert_eq!(len, payload.len() as u64);
        let mut buf = Vec::new();
        f.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, payload);

        // Unowned local file still enforces ownership on remote delete.
        assert!(!s.is_owner(&spec, &legacy_name, &alice));
        assert!(matches!(
            s.delete(&spec, &legacy_name, &alice, false),
            Err(FileError::NotOwner)
        ));

        // Record alice as owner (as an older agent would have) and verify ownership + delete.
        s.store
            .with(|c| {
                c.execute(
                    "INSERT INTO files (folder, rel_path, owner, size, sha256, created_at, expires_at, generation)
                     VALUES (?1, ?2, ?3, ?4, ?5, 1, NULL, 1)",
                    params![spec.key, legacy_name, alice.as_str(), payload.len() as i64, sha(payload)],
                )
                .map(|_| ())
            })
            .unwrap();
        assert!(s.is_owner(&spec, &legacy_name, &alice));
        assert!(!s.is_owner(&spec, &legacy_name, &bob));
        assert!(matches!(
            s.delete(&spec, &legacy_name, &bob, false),
            Err(FileError::NotOwner)
        ));
        s.delete(&spec, &legacy_name, &alice, false).unwrap();
        assert!(!spec.root.join(&legacy_name).exists());

        // Disk-only legacy file can also be removed when any_owner is true (e.g. local owner).
        std::fs::write(spec.root.join(&legacy_name), payload).unwrap();
        s.delete(&spec, &legacy_name, &bob, true).unwrap();
        assert!(!spec.root.join(&legacy_name).exists());
    }

    #[tokio::test]
    async fn colliding_200_byte_chinese_uploads_succeed_with_shortened_numbered_name() {
        let (_d, s) = shelves();
        let spec = s.folder(&Folder::Public, Role::B).unwrap();
        let alice = DeviceId::parse("alice-01").unwrap();
        let bob = DeviceId::parse("bob-01").unwrap();
        let name = format!("{}.t", "报".repeat(66));
        assert_eq!(name.len(), 200);

        let a_data = b"from alice";
        let b_data = b"from bob";
        let r1 = s
            .put(
                &spec,
                &name,
                a_data.len() as u64,
                &sha(a_data),
                &alice,
                &a_data[..],
                false,
                100,
            )
            .await
            .unwrap();
        assert_eq!(r1.path, name);
        assert_eq!(r1.path.len(), 200);

        let r2 = s
            .put(
                &spec,
                &name,
                b_data.len() as u64,
                &sha(b_data),
                &bob,
                &b_data[..],
                false,
                101,
            )
            .await
            .unwrap();
        assert_ne!(r2.path, r1.path);
        assert!(r2.path.len() <= MAX_NEW_NAME_BYTES);
        assert!(r2.path.ends_with(" (2).t"), "unexpected path: {}", r2.path);
        assert_eq!(r2.path, format!("{} (2).t", "报".repeat(64)));

        // Both files are readable and belong to their respective uploaders.
        for (path, expected, owner, other) in [
            (&r1.path, &a_data[..], &alice, &bob),
            (&r2.path, &b_data[..], &bob, &alice),
        ] {
            let (mut f, _) = s.open(&spec, path, 0).await.unwrap();
            let mut got = Vec::new();
            f.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, expected);
            assert!(s.is_owner(&spec, path, owner));
            assert!(!s.is_owner(&spec, path, other));
        }
    }

    #[tokio::test]
    async fn put_list_delete_ownership() {
        let (_d, s) = shelves();
        let spec = s.folder(&Folder::Public, Role::B).unwrap();
        let alice = DeviceId::parse("alice-01").unwrap();
        let bob = DeviceId::parse("bob-01").unwrap();
        let data = b"hello shelf";
        let r = s
            .put(
                &spec,
                "report.pdf",
                data.len() as u64,
                &sha(data),
                &alice,
                &data[..],
                false,
                100,
            )
            .await
            .unwrap();
        assert_eq!(r.path, "report.pdf");
        // bob uploads the same name → renamed, alice's file untouched
        let r2 = s
            .put(
                &spec,
                "report.pdf",
                data.len() as u64,
                &sha(data),
                &bob,
                &data[..],
                false,
                100,
            )
            .await
            .unwrap();
        assert_eq!(r2.path, "report (2).pdf");
        // alice overwriting her own file keeps the name
        let r3 = s
            .put(
                &spec,
                "report.pdf",
                3,
                &sha(b"new"),
                &alice,
                &b"new"[..],
                false,
                100,
            )
            .await
            .unwrap();
        assert_eq!(r3.path, "report.pdf");
        let list = s.list(&spec, "", &alice).unwrap();
        assert_eq!(list.len(), 2);
        assert!(list.iter().any(|e| e.path == "report.pdf" && e.mine));
        // bob cannot delete alice's file; alice can
        assert!(matches!(
            s.delete(&spec, "report.pdf", &bob, false),
            Err(FileError::NotOwner)
        ));
        s.delete(&spec, "report.pdf", &alice, false).unwrap();
        // a file the owner dropped in by hand is "local": nobody remote may delete it
        std::fs::write(spec.root.join("mine.txt"), b"x").unwrap();
        assert!(matches!(
            s.delete(&spec, "mine.txt", &alice, false),
            Err(FileError::NotOwner)
        ));
        // hash mismatch is rejected and leaves nothing behind
        assert!(matches!(
            s.put(
                &spec,
                "bad.bin",
                3,
                &sha(b"abc"),
                &alice,
                &b"abd"[..],
                false,
                100
            )
            .await,
            Err(FileError::Mismatch)
        ));
        assert!(!spec.root.join("bad.bin").exists());
        // traversal attempts never leave the folder
        assert!(
            s.put(
                &spec,
                "../escape.txt",
                1,
                &sha(b"x"),
                &alice,
                &b"x"[..],
                false,
                100
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn replacement_quota_counts_only_final_sender_bytes() {
        let (_d, s) = shelves();
        let mut spec = s.folder(&Folder::Public, Role::B).unwrap();
        spec.quota = Some(10);
        let alice = DeviceId::parse("alice-01").unwrap();
        let bob = DeviceId::parse("bob-01").unwrap();
        let put = async |who: &DeviceId, name: &str, size: usize| {
            let bytes = vec![0; size];
            s.put(
                &spec,
                name,
                size as u64,
                &sha(&bytes),
                who,
                &bytes[..],
                false,
                1,
            )
            .await
        };
        put(&alice, "daily", 10).await.unwrap();
        put(&bob, "other", 3).await.unwrap();
        assert!(matches!(
            put(&bob, "daily", 8).await,
            Err(FileError::Quota { .. })
        ));
        for size in [7, 7, 4, 7] {
            assert_eq!(put(&bob, "daily", size).await.unwrap().path, "daily (2)");
            assert_eq!(s.usage(&spec.key, &bob), 3 + size as u64);
        }
        assert!(matches!(
            put(&bob, "daily", 8).await,
            Err(FileError::Quota { .. })
        ));
        assert_eq!(s.usage(&spec.key, &bob), 10);
        assert_eq!(put(&alice, "daily", 9).await.unwrap().path, "daily");
    }

    #[tokio::test]
    async fn quota_and_folders() {
        let (_d, s) = shelves();
        assert!(matches!(
            s.folder(&Folder::Depot, Role::B),
            Err(FileError::NoSuchFolder)
        ));
        assert!(s.folder(&Folder::Inbox, Role::C).is_ok());
        let mut spec = s.folder(&Folder::Public, Role::X).unwrap();
        spec.quota = Some(10);
        let a = DeviceId::parse("alice-01").unwrap();
        s.put(
            &spec,
            "a",
            8,
            &sha(b"12345678"),
            &a,
            &b"12345678"[..],
            false,
            1,
        )
        .await
        .unwrap();
        assert!(matches!(
            s.put(
                &spec,
                "b",
                8,
                &sha(b"12345678"),
                &a,
                &b"12345678"[..],
                false,
                1
            )
            .await,
            Err(FileError::Quota { .. })
        ));
    }

    #[tokio::test]
    async fn expiry_skips_replacement_and_retries_failed_removal() {
        let (_dir, s) = shelves();
        let spec = s.folder(&Folder::Depot, Role::D).unwrap();
        let a = DeviceId::parse("alice-01").unwrap();
        let now = limits::DEPOT_RETENTION_SECS + 1;
        let path = spec.root.join("daily");
        s.put(&spec, "daily", 1, &sha(b"x"), &a, &b"x"[..], false, 0)
            .await
            .unwrap();
        let selected = s.expired(now);
        assert_eq!(selected.len(), 1);
        s.put(&spec, "daily", 1, &sha(b"y"), &a, &b"y"[..], false, now)
            .await
            .unwrap();
        assert_eq!(s.remove_expired(selected, now), 0);
        assert!(path.is_file() && s.is_owner(&spec, "daily", &a));

        let later = now * 2;
        std::fs::rename(&path, spec.root.join("saved")).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert_eq!(s.clean_expired(later), 0);
        assert!(s.is_owner(&spec, "daily", &a));
        std::fs::remove_dir(&path).unwrap();
        std::fs::rename(spec.root.join("saved"), &path).unwrap();
        assert_eq!(s.clean_expired(later), 1);
    }

    #[tokio::test]
    async fn depot_expiry() {
        let (_d, s) = shelves();
        let spec = s.folder(&Folder::Depot, Role::D).unwrap();
        let a = DeviceId::parse("alice-01").unwrap();
        s.put(&spec, "old.bin", 1, &sha(b"x"), &a, &b"x"[..], false, 0)
            .await
            .unwrap();
        assert_eq!(s.clean_expired(limits::DEPOT_RETENTION_SECS + 10), 1);
        assert!(!spec.root.join("old.bin").exists());
    }
}
