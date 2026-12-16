//! Direct main-road rekey (D-24). Only the trigger transaction creates a generation.
//! Delivery is restartable: the stored assignments are the per-device work cursor.
use crate::{
    db::{get, put},
    holds::{self, Outcome},
    now, road,
    roster::{self, Device},
    state::{App, Ctx},
};
use anyhow::{Context, Result};
use hive_crypto::rand::{network_name, random_base62};
use hive_proto::{
    DeviceId, Nonce, Role,
    audit::AuditKind,
    envelope::RoadRekeyParams,
    limits::{REKEY_DONE_AFTER_SECS, REKEY_PER_HOUR, REKEY_SETTLE_SECS, SHARED_REKEY_EVERY_SECS},
    net::{RekeyProgress, RekeyReason, RekeyState, RoadAdmission, RoadOverview},
    ws::NotifyLevel,
};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, PartialEq)]
enum Phase {
    Prepared,
    SReady,
    Done,
}

#[derive(Serialize, Deserialize)]
struct Rekey {
    generation: u64,
    target_admission: RoadAdmission,
    reason: RekeyReason,
    started_at: i64,
    state: Phase,
}

fn load(db: &Connection) -> Result<Option<Rekey>> {
    get(db, "system", "rekey")
}

pub fn waiting(db: &Connection) -> Result<bool> {
    Ok(load(db)?.is_some_and(|r| r.state == Phase::Prepared))
}

pub fn settling(db: &Connection, t: i64) -> Result<bool> {
    Ok(load(db)?.is_some_and(|r| t - r.started_at < REKEY_SETTLE_SECS))
}

/// `nonce` is absent only on an owner release. Re-evaluate the requested switch
/// against today's admission and online devices, even for a previously held request.
pub fn request(
    ctx: &mut Ctx,
    actor: &DeviceId,
    params: RoadRekeyParams,
    nonce: Option<&Nonce>,
) -> Result<Outcome> {
    let current = road::admission(ctx.db)?;
    let target = params.admission.unwrap_or(current);
    if current != target && target == RoadAdmission::Shared {
        let devices = Device::all(ctx.db)?;
        let live = ctx.app.live.lock().unwrap();
        let old: Vec<_> = devices
            .iter()
            .filter(|d| d.valid_main() && live.contains_key(d.id()) && d.lacks_generations())
            .map(|d| d.id().to_string())
            .collect();
        if !old.is_empty() {
            return Ok(Outcome::Incompatible(old));
        }
    }
    if let Some(nonce) = nonce {
        // Only the last REKEY_PER_HOUR letter timestamps are needed, across A and X.
        let t = now();
        let mut times: Vec<i64> = get(ctx.db, "system", "rekey_letters")?.unwrap_or_default();
        times.retain(|at| *at > t - 3600);
        let hold = times.len() >= REKEY_PER_HOUR as usize;
        times.push(t);
        if hold {
            times.remove(0);
        }
        put(ctx.db, "system", "rekey_letters", &times)?;
        if hold {
            return holds::hold_rekey(ctx, actor, nonce, params);
        }
    }
    let reason = if target == current {
        RekeyReason::Manual
    } else {
        RekeyReason::AdmissionChange
    };
    prepare(ctx, target, reason, Some(actor))?;
    Ok(Outcome::Applied)
}

pub fn prepare(
    ctx: &mut Ctx,
    target: RoadAdmission,
    reason: RekeyReason,
    actor: Option<&DeviceId>,
) -> Result<()> {
    let db = ctx.db;
    let generation = road::generation(db)?
        .checked_add(1)
        .context("generation exhausted")?;
    let rekey = Rekey {
        generation,
        target_admission: target,
        reason,
        started_at: now(),
        state: Phase::Prepared,
    };
    put(db, "system", "main", &(network_name(), random_base62(32)))?;
    put(db, "system", "admission", &target)?;
    put(db, "system", "generation", &generation)?;
    put(db, "system", "rekey", &rekey)?;

    // End any previous renewal overlap, but leave in-flight RPC reservations alone.
    db.execute(
        "UPDATE retire SET deadline=0 WHERE revision IS NOT NULL",
        [],
    )?;
    for mut d in Device::all(db)? {
        if d.credential.is_none() && d.expires == 0 {
            continue;
        }
        if let Some(id) = d.credential.take() {
            db.execute(
                "INSERT OR REPLACE INTO retire VALUES(?,?,0,0)",
                params![id, d.id().as_str()],
            )?;
        }
        d.expires = 0;
        d.save(ctx)?;
    }
    let phones = crate::phone::lock_changed(ctx)?;
    let why = match reason {
        RekeyReason::Manual => "手动换锁",
        RekeyReason::AdmissionChange => match target {
            RoadAdmission::Credential => "入网方式已切换为过路卡",
            RoadAdmission::Shared => "入网方式已切换为共享密码",
        },
        RekeyReason::Revocation => "持有密码的设备已吊销",
        RekeyReason::Scheduled => "定期更换共享密码",
        RekeyReason::BadgeExpired => "设备工牌过期",
    };
    let mut title = format!("已换锁（第 {generation} 代）：{why}");
    if phones > 0 {
        title += &format!("。{phones} 台手机要到设置里重新生成配置再导入");
    }
    ctx.audit(AuditKind::Rekey, actor, None, &title)?;
    ctx.notify("rekey", &title, None, NotifyLevel::Critical)?;
    ctx.after(|s| {
        s.cleanup.notify_one();
        s.rekey.notify_one();
    });
    Ok(())
}

impl Rekey {
    fn progress(&self, devices: &[Device]) -> RekeyProgress {
        let (mut moved, mut total) = (0, 0);
        // A desk-only device has no road to move: waiting for it would never end.
        for d in devices.iter().filter(|d| d.valid_main() && !d.desk_only()) {
            total += 1;
            moved += u32::from(d.reported_generation() == Some(self.generation));
        }
        RekeyProgress {
            generation: self.generation,
            state: if self.state == Phase::Prepared {
                RekeyState::WaitingForVps
            } else {
                RekeyState::Moving
            },
            reason: self.reason,
            admission: self.target_admission,
            started_at: self.started_at,
            moved,
            total,
        }
    }
}

pub fn overview(db: &Connection, devices: &[Device]) -> Result<RoadOverview> {
    Ok(RoadOverview {
        admission: road::admission(db)?,
        generation: road::generation(db)?,
        rekey: load(db)?
            .filter(|r| r.state != Phase::Done)
            .map(|r| r.progress(devices)),
    })
}

pub fn heartbeat(ctx: &mut Ctx, d: &Device) -> Result<()> {
    let Some(mut r) = load(ctx.db)? else {
        return Ok(());
    };
    if r.state == Phase::Done || !d.valid_main() || d.reported_generation() != Some(r.generation) {
        return Ok(());
    }
    if r.state == Phase::Prepared {
        if d.badge.role != Role::S || !d.assigned(r.generation) {
            return Ok(());
        }
        r.state = Phase::SReady;
        put(ctx.db, "system", "rekey", &r)?;
    }
    ctx.after(|s| s.rekey.notify_one());
    Ok(())
}

fn automatic(ctx: &mut Ctx) -> Result<()> {
    if road::admission(ctx.db)? != RoadAdmission::Shared {
        return Ok(());
    }
    let generation = road::generation(ctx.db)?;
    // Expired holders never receive the next generation, so each expiry fires only once.
    if Device::all(ctx.db)?
        .iter()
        .any(|d| d.main() && !d.revoked && d.assigned(generation) && !d.valid_main())
    {
        prepare(ctx, RoadAdmission::Shared, RekeyReason::BadgeExpired, None)?;
    } else if load(ctx.db)?.is_some_and(|r| now() - r.started_at >= SHARED_REKEY_EVERY_SECS) {
        prepare(ctx, RoadAdmission::Shared, RekeyReason::Scheduled, None)?;
    }
    Ok(())
}

// A hello can win the race with the worker just after commit. Deliver S first in
// that case too, so a shared-mode Welcome never hands back the previous card.
pub fn start_delivery(ctx: &mut Ctx) -> Result<()> {
    let Some(mut r) = load(ctx.db)? else {
        return Ok(());
    };
    if r.state == Phase::Prepared {
        roster::refresh_vps(ctx)?;
        if r.target_admission == RoadAdmission::Shared {
            r.state = Phase::SReady;
            put(ctx.db, "system", "rekey", &r)?;
        }
    }
    Ok(())
}

/// A connected device that holds the current assignment but has not run it for this long
/// gets it again: a push lost to a failed save is never repeated otherwise (review G-01).
const REDELIVER_AFTER_SECS: i64 = 60;

fn redeliver(ctx: &mut Ctx, r: &Rekey) -> Result<()> {
    let t = now();
    if t - r.started_at < REDELIVER_AFTER_SECS {
        return Ok(());
    }
    let live: Vec<DeviceId> = ctx.app.live.lock().unwrap().keys().cloned().collect();
    for id in live {
        let Some(d) = Device::find(ctx.db, &id)? else {
            continue;
        };
        let stopped =
            d.hb.as_ref()
                .is_some_and(|h| h.road.mode == hive_proto::heartbeat::RoadMode::Stopped);
        if stopped
            || !d.valid_main()
            || !d.assigned(r.generation)
            || d.reported_generation() == Some(r.generation)
        {
            continue;
        }
        let mut sent = ctx.app.redelivered.lock().unwrap();
        if sent
            .get(&id)
            .is_some_and(|at| t - at < REDELIVER_AFTER_SECS)
        {
            continue;
        }
        sent.insert(id.clone(), t);
        drop(sent);
        // The stored assignment as it is: no new card, no new revision.
        ctx.send(
            &id,
            hive_proto::ws::ServerFrame::Assignments {
                assignments: d.assignments(),
            },
        );
    }
    Ok(())
}

fn pending(ctx: &mut Ctx) -> Result<Option<(u64, Vec<DeviceId>)>> {
    automatic(ctx)?;
    start_delivery(ctx)?;
    let Some(r) = load(ctx.db)? else {
        return Ok(None);
    };
    // While waiting for the VPS only the VPS holds the new generation, so this resends to it.
    redeliver(ctx, &r)?;
    // Once the VPS runs a generation, keep delivering it; `Done` only ends the progress
    // display, not the work for a device that is still missing it (review G-03).
    if r.state == Phase::Prepared {
        return Ok(None);
    }
    let ids = Device::all(ctx.db)?
        .into_iter()
        .filter(|d| d.valid_main() && !d.assigned(r.generation))
        .map(|d| d.badge.device_id)
        .collect();
    Ok(Some((r.generation, ids)))
}

/// One worker, woken after commit by triggers and heartbeats, also ticks on startup and
/// periodically. RPCs never hold a SQLite transaction or block heartbeat ingestion.
pub async fn advance(app: &App) -> Result<()> {
    let Some((generation, ids)) = app.tx(pending).await? else {
        return Ok(());
    };
    for id in ids {
        if app.renew(id).await.is_err() {
            tracing::warn!("road assignment pending; will retry");
        }
    }
    app.tx(move |ctx| {
        let Some(mut r) = load(ctx.db)? else {
            return Ok(());
        };
        if r.generation == generation && r.state == Phase::SReady {
            let progress = r.progress(&Device::all(ctx.db)?);
            if progress.moved == progress.total || now() - r.started_at >= REKEY_DONE_AFTER_SECS {
                r.state = Phase::Done;
                put(ctx.db, "system", "rekey", &r)?;
            }
        }
        Ok(())
    })
    .await
}
