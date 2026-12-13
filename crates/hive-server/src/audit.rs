use crate::{
    db::{get, json, put, query},
    now,
};
use anyhow::{Result, ensure};
use hive_crypto::audit::{seal_event, verify_audit_chain};
use hive_proto::{
    DeviceId,
    audit::{AUDIT_GENESIS, AuditEvent, AuditKind},
    ui::ActivityPage,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;

pub fn append(
    db: &Connection,
    kind: AuditKind,
    actor: Option<&DeviceId>,
    target: Option<&DeviceId>,
    summary: &str,
) -> Result<AuditEvent> {
    let last: Option<(u64, String)> = db
        .query_row(
            "SELECT seq,json_extract(event,'$.hash') FROM audit ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (seq, hash) = last.unzip();
    check_head(db, seq.unwrap_or(0), hash.as_deref())?;
    let e = seal_event(
        AuditEvent {
            seq: seq.unwrap_or(0) + 1,
            at: now(),
            kind,
            actor: actor.cloned(),
            target: target.cloned(),
            summary: summary.into(),
            detail: serde_json::Value::Null,
            prev_hash: String::new(),
            hash: String::new(),
        },
        hash.as_deref(),
    );
    db.execute("INSERT INTO audit VALUES(?,?)", params![e.seq, json(&e)?])?;
    put(db, "system", "audit_head", &(e.seq, &e.hash))?;
    Ok(e)
}

fn check_head(db: &Connection, seq: u64, hash: Option<&str>) -> Result<()> {
    let head: Option<(u64, String)> = get(db, "system", "audit_head")?;
    ensure!(head.is_some_and(|(n, h)| n == seq && h == hash.unwrap_or(AUDIT_GENESIS)));
    Ok(())
}

#[derive(Default, Deserialize)]
pub struct Filter {
    pub device: Option<String>,
    pub kind: Option<String>,
    pub before: Option<u64>,
    pub limit: Option<usize>,
}
pub fn page(db: &Connection, f: Filter) -> Result<ActivityPage> {
    let limit = f.limit.unwrap_or(50).clamp(1, 200);
    let mut events: Vec<AuditEvent> = query(
        db,
        "SELECT event FROM audit WHERE seq<?1
        AND (?2 IS NULL OR json_extract(event,'$.actor')=?2 OR json_extract(event,'$.target')=?2)
        AND (?3 IS NULL OR json_extract(event,'$.kind')=?3) ORDER BY seq DESC LIMIT ?4",
        params![
            f.before.unwrap_or(i64::MAX as u64),
            f.device.filter(|s| !s.is_empty()),
            f.kind.filter(|s| !s.is_empty()),
            limit + 1
        ],
    )?;
    let next_before = (events.len() > limit).then(|| events[limit - 1].seq);
    events.truncate(limit);
    Ok(ActivityPage {
        events,
        next_before,
    })
}
pub fn check(db: &mut Connection) -> Result<()> {
    let tx = db.transaction()?;
    ensure!(tx.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))? == "ok");
    let mut prev = None;
    let mut seq = 0u64;
    let mut stmt = tx.prepare("SELECT seq,event FROM audit ORDER BY seq")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let e: AuditEvent = serde_json::from_str(&row.get::<_, String>(1)?)?;
        seq += 1;
        ensure!(
            seq == row.get::<_, u64>(0)?
                && e.seq == seq
                && verify_audit_chain(std::slice::from_ref(&e), prev.as_deref()).is_ok()
        );
        prev = Some(e.hash);
    }
    check_head(&tx, seq, prev.as_deref())
}
