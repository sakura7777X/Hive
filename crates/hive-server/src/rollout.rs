use crate::{
    db::{get, put},
    now,
    roster::Device,
    state::Ctx,
};
use anyhow::{Context, Result, ensure};
use hive_crypto::{sha256_hex, verify_by};
use hive_proto::{
    DeviceId, Role,
    audit::AuditKind,
    badge::BadgeBody,
    envelope::RolloutStartParams,
    limits::GREEN_WITHIN_SECS,
    release::RolloutOrder,
    ws::{NotifyLevel, ServerFrame},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Serialize, Deserialize)]
struct Progress {
    params: RolloutStartParams,
    stage: usize,
    sent: BTreeSet<DeviceId>,
    healthy_since: Option<i64>,
}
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
                && (s.devices.is_empty() != (s.percent == 0)))
    );
    Ok(o)
}
pub fn start(ctx: &mut Ctx, a: &BadgeBody, params: RolloutStartParams) -> Result<()> {
    let order = verify(ctx, a, &params)?;
    ensure!(get::<bool>(ctx.db, "order", order.id.as_str())?.is_none());
    put(ctx.db, "order", order.id.as_str(), &true)?;
    put(
        ctx.db,
        "system",
        "rollout",
        &Progress {
            params,
            stage: 0,
            sent: BTreeSet::new(),
            healthy_since: Some(now()),
        },
    )?;
    ctx.notify(
        "rollout",
        "Rollout started",
        Some(&a.device_id),
        NotifyLevel::Warning,
    )?;
    ctx.audit(
        AuditKind::Update,
        Some(&a.device_id),
        None,
        "Signed rollout started",
    )?;
    tick(ctx, None)
}
pub fn tick(ctx: &mut Ctx, reconnect: Option<&DeviceId>) -> Result<()> {
    let Some(mut p) = get::<Progress>(ctx.db, "system", "rollout")? else {
        return Ok(());
    };
    let issuer = p.params.order.decode_unverified()?.issuer;
    let a = Device::load(ctx.db, &issuer)?;
    if a.revoked || ctx.app.verify(&a.chain).is_err() {
        return Ok(());
    }
    // A removed or rotated release key pauses this plan; it must not prevent
    // device handshakes or other maintenance from committing.
    let Ok(order) = verify(ctx, &a.badge, &p.params) else {
        return Ok(());
    };
    let frame = ServerFrame::Rollout {
        manifest: p.params.manifest.clone(),
        order: p.params.order.clone(),
    };
    if let Some(id) = reconnect {
        if p.sent.contains(id) && Device::load(ctx.db, id)?.version.as_ref() != Some(&order.version)
        {
            ctx.send(id, frame);
        }
        return Ok(());
    }
    let Some(stage) = order.stages.get(p.stage) else {
        return Ok(());
    };
    let devices = Device::all(ctx.db)?;
    let healthy = devices.iter().filter(|d| p.sent.contains(d.id())).all(|d| {
        !d.revoked
            && d.seen.is_some_and(|t| now() - t <= GREEN_WITHIN_SECS)
            && d.hb
                .as_ref()
                .is_some_and(|h| h.agent_version == order.version)
    });
    if !healthy {
        p.healthy_since = None;
    } else if now() - *p.healthy_since.get_or_insert_with(now) >= stage.wait_secs as i64 {
        let remaining: Vec<_> = devices
            .into_iter()
            .filter(|d| !d.revoked && d.main() && !p.sent.contains(d.id()))
            .collect();
        let count = (remaining.len() * stage.percent as usize).div_ceil(100);
        for (i, mut d) in remaining.into_iter().enumerate() {
            if i < count || stage.devices.contains(d.id()) {
                p.sent.insert(d.id().clone());
                d.update = Some(order.version.clone());
                d.save(ctx)?;
                ctx.send(d.id(), frame.clone());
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
