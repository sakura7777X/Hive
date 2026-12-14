//! Durable owner approvals. A release is a fresh signed X action, not a replay
//! of the original envelope. Keep the nonce even when the owner drops a hold.
use crate::{db::json, rekey, revocation, roster::Device, state::Ctx};
use anyhow::{Result, ensure};
use hive_proto::{
    DeviceId, Nonce, Role,
    audit::AuditKind,
    envelope::{HeldReleaseParams, RoadRekeyParams},
    net::RoadAdmission,
    revocation::RevocationNotice,
    ws::NotifyLevel,
};
use rusqlite::params;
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
        "INSERT INTO holds(nonce,notice) VALUES(?,?)",
        params![
            format!("road.rekey:{actor}:{}", nonce.as_str()),
            json(&held)?
        ],
    )?;
    let id = ctx.db.last_insert_rowid() as u64;
    let action = match params.admission {
        None => "Road rekey",
        Some(RoadAdmission::Credential) => "Rekey with pass cards",
        Some(RoadAdmission::Shared) => "Rekey with shared password",
    };
    let title = format!("{action} held #{id}");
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
