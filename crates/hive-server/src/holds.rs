//! Durable owner approvals. A release is a fresh signed X action, not a replay
//! of the original envelope. Keep the nonce even when the owner drops a hold.
use crate::{db::json, now, rekey, revocation, roster::Device, state::Ctx};
use anyhow::{Result, ensure};
use hive_proto::{
    DeviceId, Nonce, Role,
    audit::AuditKind,
    badge::Issuer,
    envelope::{HeldReleaseParams, RoadRekeyParams},
    net::RoadAdmission,
    revocation::RevocationNotice,
    ui::{HeldItem, HeldKind},
    ws::NotifyLevel,
};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

// Untagged so existing holds.notice rows (raw signed revocation notices) still work.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Held {
    Revocation(Box<RevocationNotice>),
    Rekey {
        actor: DeviceId,
        params: RoadRekeyParams,
    },
}

pub enum Outcome {
    Applied,
    Held(u64),
    Incompatible(Vec<String>),
    /// Refused because of the current state; the text is safe to show (no secrets).
    Conflict(String),
}

/// Pending holds, oldest first, projected into `HeldItem` (no signed docs, signatures or secrets).
pub fn pending(db: &Connection) -> Result<Vec<HeldItem>> {
    let mut stmt =
        db.prepare("SELECT id, notice, at FROM holds WHERE notice IS NOT NULL ORDER BY id ASC")?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, u64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<i64>>(2)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (id, doc, held_at) = row?;
        let item = match serde_json::from_str::<Held>(&doc)? {
            Held::Revocation(notice) => {
                let r = notice.revocation.decode_unverified()?;
                let requested_by = match r.issuer {
                    Issuer::Device(id) => Some(id),
                    Issuer::Root => notice
                        .issuer_chain
                        .leaf()
                        .and_then(|b| b.decode_unverified().ok())
                        .map(|b| b.device_id),
                };
                HeldItem {
                    id,
                    kind: HeldKind::Revocation,
                    requested_by,
                    target: Some(r.target_device),
                    reason: (!r.reason.is_empty()).then_some(r.reason),
                    admission: None,
                    held_at,
                }
            }
            Held::Rekey { actor, params } => HeldItem {
                id,
                kind: HeldKind::Rekey,
                requested_by: Some(actor),
                target: None,
                reason: None,
                admission: params.admission,
                held_at,
            },
        };
        out.push(item);
    }
    Ok(out)
}

pub fn hold_rekey(
    ctx: &mut Ctx,
    actor: &DeviceId,
    nonce: &Nonce,
    params: RoadRekeyParams,
) -> Result<Outcome> {
    let held = Held::Rekey {
        actor: actor.clone(),
        params,
    };
    ctx.db.execute(
        "INSERT INTO holds(nonce,notice,at) VALUES(?,?,?)",
        params![
            format!("road.rekey:{actor}:{}", nonce.as_str()),
            json(&held)?,
            now()
        ],
    )?;
    let id = ctx.db.last_insert_rowid() as u64;
    let action = match params.admission {
        None => "换锁",
        Some(RoadAdmission::Credential) => "换锁并改用过路卡",
        Some(RoadAdmission::Shared) => "换锁并改用共享密码",
    };
    let title = format!("{action}已拦下，等本人放行（#{id}）");
    ctx.notify("held", &title, None, NotifyLevel::Critical)?;
    ctx.audit(AuditKind::Rekey, Some(actor), None, &title)?;
    Ok(Outcome::Held(id))
}

pub fn release(ctx: &mut Ctx, x: &DeviceId, p: HeldReleaseParams) -> Result<Outcome> {
    let doc: String = ctx.db.query_row(
        "SELECT notice FROM holds WHERE id=? AND notice IS NOT NULL",
        [p.held_id],
        |r| r.get(0),
    )?;
    let kind = match serde_json::from_str(&doc)? {
        Held::Revocation(notice) => {
            if p.release {
                revocation::publish(ctx, *notice, true)?;
            }
            AuditKind::Revoke
        }
        Held::Rekey { actor, params } => {
            if p.release {
                let d = Device::load(ctx.db, &actor)?;
                ensure!(
                    !d.revoked && matches!(ctx.app.verify(&d.chain)?.role(), Role::A | Role::X)
                );
                let outcome = rekey::request(ctx, &actor, params, None)?;
                if !matches!(outcome, Outcome::Applied) {
                    return Ok(outcome);
                }
            }
            AuditKind::Rekey
        }
    };
    ctx.db
        .execute("UPDATE holds SET notice=NULL WHERE id=?", [p.held_id])?;
    ctx.audit(
        kind,
        Some(x),
        None,
        if p.release {
            "Hold released"
        } else {
            "Hold dropped"
        },
    )?;
    Ok(Outcome::Applied)
}
