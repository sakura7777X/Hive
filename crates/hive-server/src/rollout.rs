use crate::{
    db::{get, put},
    holds::Outcome,
    now,
    roster::Device,
    state::Ctx,
};
use anyhow::{Context, Result, ensure};
use hive_crypto::{sha256_hex, verify_by};
use hive_proto::{
    DeviceId, Role,
    audit::AuditKind,
    badge::{BadgeBody, HolderKind},
    envelope::RolloutStartParams,
    heartbeat::Heartbeat,
    limits::GREEN_WITHIN_SECS,
    release::RolloutOrder,
    ws::{NotifyLevel, ServerFrame},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize, Deserialize)]
struct Progress {
    params: RolloutStartParams,
    stage: usize,
    sent: BTreeSet<DeviceId>,
    #[serde(default)]
    sent_stage: BTreeMap<DeviceId, usize>,
    healthy_since: Option<i64>,
    /// When each device was last handed the update (dispatch, reconnect, line report).
    #[serde(default)]
    handed: BTreeMap<DeviceId, i64>,
}

/// A line report this soon after a hand-over does not hand over again: a B reports all
/// its lines right after it reconnects, and the reconnect just handed them all over
/// (review Q-04).
const HANDED_QUIET_SECS: i64 = 30;
fn verify(ctx: &Ctx, a: &BadgeBody, p: &RolloutStartParams) -> Result<RolloutOrder> {
    let m = verify_by(
        &p.manifest,
        ctx.app
            .config
            .update_pubkey
            .as_ref()
            .context("no release key")?,
    )?;
    let o = verify_by(&p.order, &a.pubkey)?;
    ensure!(
        a.role == Role::A
            && m.v == 1
            && o.v == 1
            && o.issuer == a.device_id
            && o.version == m.version
            && o.manifest_sha256 == sha256_hex(&p.manifest.payload_bytes()?)
    );
    ensure!(
        !o.stages.is_empty()
            && o.stages.iter().all(|s| s.percent <= 100
                && s.wait_secs <= i64::MAX as u64
                // Named devices, a share of the main network, or both (the last batch
                // names the C devices next to its 100 %).
                && (!s.devices.is_empty() || s.percent > 0))
    );
    Ok(o)
}
pub fn start(ctx: &mut Ctx, a: &BadgeBody, params: RolloutStartParams) -> Result<Outcome> {
    let order = verify(ctx, a, &params)?;
    // The owner's devices (X) are left out of every share of the main network before the
    // last batch (see `tick`), so the last batch is the only place they can be reached.
    // Orders where that goes wrong are refused when they are registered (review M-03);
    // orders already running keep going as they are. A since 0.1.2 never writes them.
    let last = order.stages.len() - 1;
    ensure!(
        order.stages[..last].iter().all(|s| s.percent == 0) || order.stages[last].percent == 100,
        "a share of the main network before the last batch needs a last batch of 100 %"
    );
    for (i, stage) in order.stages.iter().enumerate() {
        for id in &stage.devices {
            let d = Device::load(ctx.db, id)?;
            ensure!(!d.revoked && d.badge.holder == HolderKind::Agent);
            // An X only prompts its owner: named in a batch others wait on, it would hold
            // the whole rollout up.
            ensure!(
                i == last || d.badge.role != Role::X,
                "the owner's devices can only be named in the last batch"
            );
            if let Some(manager) = &d.badge.manager {
                let b = Device::load(ctx.db, manager)?;
                // The first batch starts now, so its C devices must be reachable through
                // their B. A C named for a later batch whose line B has not reported yet
                // must not sink the whole order (review N-07): its B hands the update over
                // once the line is known.
                ensure!(!b.revoked && b.badge.role == Role::B && (i > 0 || d.line.is_some()));
            }
        }
    }
    ensure!(get::<bool>(ctx.db, "order", order.id.as_str())?.is_none());
    // There is one rollout at a time. A plan that still has stages to dispatch is only
    // replaced on purpose; a finished one (every stage sent) simply gives way.
    if let Some(running) = get::<Progress>(ctx.db, "system", "rollout")? {
        let old = running.params.order.decode_unverified()?;
        if running.stage < old.stages.len() {
            if !params.replace {
                return Ok(Outcome::Conflict(format!(
                    "Rollout of {} (order {}) is still in progress; replace it explicitly to start a new one",
                    old.version, old.id
                )));
            }
            supersede(ctx, &running, &old)?;
            ctx.audit(
                AuditKind::Update,
                Some(&a.device_id),
                None,
                "Running rollout replaced by a new signed order",
            )?;
        }
    }
    put(ctx.db, "order", order.id.as_str(), &true)?;
    put(
        ctx.db,
        "system",
        "rollout",
        &Progress {
            params,
            stage: 0,
            sent: BTreeSet::new(),
            sent_stage: BTreeMap::new(),
            healthy_since: Some(now()),
            handed: BTreeMap::new(),
        },
    )?;
    ctx.notify(
        "rollout",
        "开始推送更新",
        Some(&a.device_id),
        NotifyLevel::Warning,
    )?;
    ctx.audit(
        AuditKind::Update,
        Some(&a.device_id),
        None,
        "Signed rollout started",
    )?;
    tick(ctx, None)?;
    Ok(Outcome::Applied)
}

/// Devices the replaced plan already reached keep what they installed, but those still
/// waiting are no longer offered (or watched for) the old version.
fn supersede(ctx: &mut Ctx, running: &Progress, old: &RolloutOrder) -> Result<()> {
    for id in &running.sent {
        let Ok(mut d) = Device::load(ctx.db, id) else {
            continue;
        };
        if d.update.as_ref() == Some(&old.version) && d.version.as_ref() != Some(&old.version) {
            d.update = None;
            d.save(ctx)?;
        }
    }
    Ok(())
}
fn newer(version: &str, than: &str) -> bool {
    match (
        semver::Version::parse(version),
        semver::Version::parse(than),
    ) {
        (Ok(a), Ok(b)) => a > b,
        _ => false,
    }
}
fn ready(d: &Device, h: &Heartbeat, version: &str) -> bool {
    h.agent_version == version && h.update_confirmed && h.road.ready(d.main())
}

/// Process hello before reconnect dispatch. d.hb is the last actual beat, not the hello.
pub fn report_version(
    ctx: &mut Ctx,
    d: &mut Device,
    version: &str,
    failed: Option<&hive_proto::Nonce>,
) -> Result<()> {
    if d.update.as_deref().is_some_and(|t| newer(version, t)) {
        // Somebody installed a later version by hand: the planned one is history, not undone.
        d.update = None;
    } else if let Some(target) = &d.update
        && target != version
    {
        let observed = d.hb.as_ref().is_some_and(|h| &h.agent_version == target);
        let reported = if let Some(id) = failed
            && let Some(p) = get::<Progress>(ctx.db, "system", "rollout")?
        {
            p.sent.contains(d.id()) && &p.params.order.decode_unverified()?.id == id
        } else {
            false
        };
        if observed || reported {
            // Keep the device in `sent` to block promotion, but do not reoffer it.
            // A fresh signed plan explicitly sets `update` again.
            d.update = None;
            ctx.notify(
                "rollback",
                "更新没成功，设备已换回原版本",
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
    }
    d.version = Some(version.into());
    Ok(())
}

// A failing beat followed by a good one between maintenance ticks still breaks the window.
pub fn observe(ctx: &Ctx, d: &Device, h: &Heartbeat, t: i64) -> Result<()> {
    if let Some(version) = d.update.as_deref()
        && (!ready(d, h, version) || d.seen.is_none_or(|s| t - s > GREEN_WITHIN_SECS))
        && let Some(mut p) = get::<Progress>(ctx.db, "system", "rollout")?
        && p.sent.contains(d.id())
        && p.healthy_since.take().is_some()
    {
        put(ctx.db, "system", "rollout", &p)?;
    }
    Ok(())
}

/// The rollout in progress with its verified order and issuer, or `None` when there is
/// none or it is paused (issuer revoked, release key removed or rotated).
fn running(ctx: &Ctx) -> Result<Option<(Progress, RolloutOrder, Device)>> {
    let Some(p) = get::<Progress>(ctx.db, "system", "rollout")? else {
        return Ok(None);
    };
    let issuer = p.params.order.decode_unverified()?.issuer;
    let a = Device::load(ctx.db, &issuer)?;
    if a.revoked || ctx.app.verify(&a.chain).is_err() {
        return Ok(None);
    }
    // A removed or rotated release key pauses this plan; it must not prevent
    // device handshakes or other maintenance from committing.
    let Ok(order) = verify(ctx, &a.badge, &p.params) else {
        return Ok(None);
    };
    Ok(Some((p, order, a)))
}

fn frame(p: &Progress, a: &Device, stage: usize, target: &DeviceId) -> ServerFrame {
    ServerFrame::Rollout {
        manifest: p.params.manifest.clone(),
        order: p.params.order.clone(),
        stage: Some(stage),
        targets: vec![target.clone()],
        issuer_chain: Some(a.chain.clone()),
    }
}

/// Hand the update again to devices that were sent it but have not installed it, through
/// `via` (a B for its C devices, or the device itself): every such device behind `via`, or
/// only those in `only`.
fn redeliver(ctx: &mut Ctx, via: &DeviceId, only: Option<&[DeviceId]>) -> Result<()> {
    let Some((mut p, order, a)) = running(ctx)? else {
        return Ok(());
    };
    let t = now();
    let mut handed = vec![];
    for d in Device::all(ctx.db)?.iter().filter(|d| {
        p.sent.contains(d.id())
            && only.is_none_or(|ids| {
                ids.contains(d.id())
                    && p.handed
                        .get(d.id())
                        .is_none_or(|h| t - h >= HANDED_QUIET_SECS)
            })
            && !d.revoked
            && d.update.as_ref() == Some(&order.version)
            && d.version.as_ref() != Some(&order.version)
            && d.badge.manager.as_ref().unwrap_or(d.id()) == via
    }) {
        let stage = p.sent_stage.get(d.id()).copied().or_else(|| {
            order
                .stages
                .iter()
                .take(p.stage)
                .position(|s| s.devices.contains(d.id()) || (d.main() && s.percent > 0))
        });
        if let Some(stage) = stage {
            ctx.send(via, frame(&p, &a, stage, d.id()));
            handed.push(d.id().clone());
        }
    }
    if handed.is_empty() {
        return Ok(());
    }
    for id in handed {
        p.handed.insert(id, t);
    }
    put(ctx.db, "system", "rollout", &p)
}

/// Move every recorded hand-over `secs` into the past.
#[cfg(test)]
pub(crate) fn age_hand_overs(ctx: &Ctx, secs: i64) -> Result<()> {
    let Some(mut p) = get::<Progress>(ctx.db, "system", "rollout")? else {
        return Ok(());
    };
    for t in p.handed.values_mut() {
        *t -= secs;
    }
    put(ctx.db, "system", "rollout", &p)
}

/// A B reported its lines: the C devices on them that were named while their line was
/// unknown here (or while the B could not read it) are handed the update again, as on a
/// reconnect, but only those, not the B or its other lines (reviews M-04, P-07).
pub fn lines_reported(ctx: &mut Ctx, b: &DeviceId, lines: &[DeviceId]) -> Result<()> {
    redeliver(ctx, b, Some(lines))
}

pub fn tick(ctx: &mut Ctx, reconnect: Option<&DeviceId>) -> Result<()> {
    if let Some(id) = reconnect {
        return redeliver(ctx, id, None);
    }
    let Some((mut p, order, a)) = running(ctx)? else {
        return Ok(());
    };
    let issuer = a.id().clone();
    let Some(stage) = order.stages.get(p.stage) else {
        return Ok(());
    };
    let devices = Device::all(ctx.db)?;
    let healthy = devices.iter().filter(|d| p.sent.contains(d.id())).all(|d| {
        !d.revoked
            && d.update.as_ref() == Some(&order.version)
            && d.version.as_ref() == Some(&order.version)
            && d.seen.is_some_and(|t| now() - t <= GREEN_WITHIN_SECS)
            && d.hb.as_ref().is_some_and(|h| ready(d, h, &order.version))
    });
    if !healthy {
        p.healthy_since = None;
    } else if now() - *p.healthy_since.get_or_insert_with(now) >= stage.wait_secs as i64 {
        // Only explicit C ids can be resolved by B from the frozen signed order.
        // Percentage stages count main-network agents, in stable device-id order.
        // The owner's devices (X) only get a prompt and install when the owner says so
        // (plan 13): in a batch that others wait on they would hold everything up, so a
        // share of the main network leaves them for the last batch.
        let last = p.stage + 1 == order.stages.len();
        let mut remaining: Vec<_> = devices
            .into_iter()
            .filter(|d| {
                !d.revoked
                    && (stage.devices.contains(d.id())
                        || (d.main() && (last || d.badge.role != Role::X)))
                    && !p.sent.contains(d.id())
            })
            .collect();
        // Devices that are not here now go last: in an early batch they would hold up
        // everybody behind them until they come back.
        let t = now();
        remaining.sort_by_key(|d| d.seen.is_none_or(|s| t - s > GREEN_WITHIN_SECS));
        let count = (remaining.len() * stage.percent as usize).div_ceil(100);
        for (i, mut d) in remaining.into_iter().enumerate() {
            if i < count || stage.devices.contains(d.id()) {
                p.sent.insert(d.id().clone());
                p.sent_stage.insert(d.id().clone(), p.stage);
                p.handed.insert(d.id().clone(), now());
                d.update = Some(order.version.clone());
                d.save(ctx)?;
                ctx.send(
                    d.badge.manager.as_ref().unwrap_or(d.id()),
                    frame(&p, &a, p.stage, d.id()),
                );
                ctx.audit(
                    AuditKind::Update,
                    Some(&issuer),
                    Some(d.id()),
                    "Rollout stage dispatched",
                )?;
            }
        }
        p.stage += 1;
        p.healthy_since = None;
    }
    put(ctx.db, "system", "rollout", &p)
}
