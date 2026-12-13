use crate::{lights, now, roster::Device, state::Ctx};
use anyhow::{Result, ensure};
use hive_crypto::verify_by;
use hive_proto::{
    Role, Signed,
    audit::AuditKind,
    badge::{BadgeBody, BadgeChain, HolderKind},
    device::MetricsPoint,
    heartbeat::{Heartbeat, Metrics},
    limits::{MAX_CLOCK_SKEW_SECS, RED_AFTER_SECS, WARN_CLOCK_SKEW_SECS},
    ui::UiEvent,
    ws::NotifyLevel,
};
use rusqlite::{Connection, params};

pub fn relay(ctx: &mut Ctx, b: &BadgeBody, chain: BadgeChain, hb: Signed<Heartbeat>) -> Result<()> {
    let c = ctx.app.verify(&chain)?.leaf;
    ensure!(
        b.role == Role::B
            && c.role == Role::C
            && c.manager.as_ref() == Some(&b.device_id)
            && c.holder == HolderKind::Agent
    );
    let h = verify_by(&hb, &c.pubkey)?;
    ensure!(h.at.abs_diff(now()) <= MAX_CLOCK_SKEW_SECS as u64);
    let d = Device::register(ctx, c, chain)?;
    ensure!(
        d.hb.as_ref()
            .is_none_or(|old| (old.at, old.seq) < (h.at, h.seq))
    );
    store(ctx, d, h)
}
fn disk_full(m: &Metrics) -> bool {
    m.disk_total > 0 && m.disk_used as f64 / m.disk_total as f64 >= 0.9
}
fn skew(h: &Heartbeat) -> bool {
    h.clock_skew_secs
        .is_some_and(|s| s.unsigned_abs() > WARN_CLOCK_SKEW_SECS as u64)
}
pub fn store(ctx: &mut Ctx, mut d: Device, h: Heartbeat) -> Result<()> {
    ensure!(!d.revoked && h.v == 1 && &h.device_id == d.id());
    let t = now();
    crate::rollout::observe(ctx, &d, &h, t)?;
    if disk_full(&h.metrics) && !d.hb.as_ref().is_some_and(|v| disk_full(&v.metrics)) {
        ctx.notify(
            "disk",
            "Disk usage above 90%",
            Some(d.id()),
            NotifyLevel::Warning,
        )?;
    }
    if skew(&h) && !d.hb.as_ref().is_some_and(skew) {
        ctx.notify(
            "clock",
            "Clock skew exceeds 30 seconds",
            Some(d.id()),
            NotifyLevel::Warning,
        )?;
    }
    if d.update.is_some() && d.update == d.version && d.version.as_ref() != Some(&h.agent_version) {
        ctx.notify(
            "rollback",
            "Version changed after update",
            Some(d.id()),
            NotifyLevel::Warning,
        )?;
        ctx.audit(
            AuditKind::Rollback,
            Some(d.id()),
            None,
            "Version changed after update",
        )?;
    }
    sample(ctx.db, d.id().as_str(), t, &h.metrics)?;
    if d.seen.is_none_or(|seen| t - seen > RED_AFTER_SECS) {
        d.since = Some(t);
    }
    d.seen = Some(t);
    d.red_alert = false;
    d.version = Some(h.agent_version.clone());
    d.platform = h.platform;
    d.hostname = Some(h.hostname.clone());
    d.hb = Some(h);
    d.save(ctx)?;
    ctx.event(UiEvent::Device {
        device: lights::view(&d),
    });
    Ok(())
}
pub fn alerts(ctx: &mut Ctx) -> Result<()> {
    for mut d in Device::all(ctx.db)? {
        if !d.red_alert && !d.revoked && d.seen.is_some_and(|t| now() - t > RED_AFTER_SECS) {
            d.red_alert = true;
            d.save(ctx)?;
            ctx.event(UiEvent::Device {
                device: lights::view(&d),
            });
            ctx.notify(
                "device_red",
                "No heartbeat for three minutes",
                Some(d.id()),
                NotifyLevel::Warning,
            )?;
        }
    }
    Ok(())
}
pub fn sample(db: &Connection, id: &str, t: i64, m: &Metrics) -> Result<()> {
    let pct = |n: u64, d: u64| {
        if d == 0 {
            0.
        } else {
            n as f64 * 100. / d as f64
        }
    };
    db.execute(
        "INSERT OR REPLACE INTO metrics VALUES(?,?,30,?,?,?,?,?)",
        params![
            id,
            t / 30 * 30,
            m.cpu_pct,
            pct(m.mem_used, m.mem_total),
            pct(m.disk_used, m.disk_total),
            m.net_rx_bps as f64,
            m.net_tx_bps as f64
        ],
    )?;
    Ok(())
}
pub fn rollup(db: &Connection, t: i64) -> Result<()> {
    // Never recompute an already-closed bucket from partially purged raw samples.
    db.execute(
        "INSERT OR IGNORE INTO metrics
        SELECT device,at/300*300,300,avg(cpu),avg(mem),avg(disk),avg(rx),avg(tx)
        FROM metrics WHERE width=30 AND at<? GROUP BY device,at/300",
        [t / 300 * 300],
    )?;
    db.execute(
        "DELETE FROM metrics WHERE (width=30 AND at<?) OR at<?",
        params![t - 86400, t - 30 * 86400],
    )?;
    Ok(())
}
pub fn history(db: &Connection, id: &str, long: bool) -> Result<Vec<MetricsPoint>> {
    let (width, days) = if long { (300, 30) } else { (30, 1) };
    let mut stmt = db.prepare(
        "SELECT at,cpu,mem,disk,rx,tx FROM metrics
         WHERE device=? AND width=? AND at>=? ORDER BY at",
    )?;
    let points = stmt.query_map(params![id, width, now() - days * 86400], |r| {
        Ok(MetricsPoint {
            at: r.get(0)?,
            cpu_pct: r.get(1)?,
            mem_pct: r.get(2)?,
            disk_pct: r.get(3)?,
            rx_bps: r.get::<_, f64>(4)? as u64,
            tx_bps: r.get::<_, f64>(5)? as u64,
        })
    })?;
    Ok(points.collect::<rusqlite::Result<Vec<_>>>()?)
}
