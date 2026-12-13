use crate::db::private_file;
use anyhow::{Context, Result};
use rusqlite::Connection;
use std::{
    fs,
    path::{Path, PathBuf},
};
use time::{OffsetDateTime, macros::format_description};

pub fn backup(db: &Connection, path: &Path) -> Result<()> {
    private_file(path)?;
    db.execute("VACUUM INTO ?1", [path.to_str().context("backup path")?])?;
    Ok(())
}

pub fn daily(db: &Connection, data: &Path) -> Result<()> {
    let dir = data.join("backups");
    fs::create_dir_all(&dir)?;
    let date = OffsetDateTime::now_utc().format(format_description!("[year][month][day]"))?;
    let file = dir.join(format!("hive-{date}.db"));
    if !file.try_exists()? {
        let tmp = dir.join(format!("{}.tmp", uuid::Uuid::new_v4()));
        backup(db, &tmp)?;
        fs::rename(tmp, file)?;
    }
    let mut files: Vec<PathBuf> = vec![];
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if entry.file_type()?.is_file()
            && name
                .to_str()
                .and_then(|n| n.strip_prefix("hive-"))
                .and_then(|n| n.strip_suffix(".db"))
                .is_some_and(|s| s.len() == 8 && s.bytes().all(|b| b.is_ascii_digit()))
        {
            files.push(entry.path());
        }
    }
    files.sort();
    for old in files.iter().rev().skip(14) {
        fs::remove_file(old)?;
    }
    Ok(())
}
