use crate::{
    db::{json, put},
    now, rekey, road,
    roster::{self, Device},
    state::Ctx,
};
use anyhow::{Result, ensure};
use hive_crypto::{RevocationSet, verify, verify_by};
use hive_proto::{
    DeviceId, Role, Signed,
    audit::AuditKind,
    badge::Issuer,
    envelope::HeldReleaseParams,
    limits::{A_REVOCATIONS_PER_HOUR, MAX_CLOCK_SKEW_SECS},
    net::RekeyReason,
    revocation::{Restore, RevocationNotice},
    ws::{NotifyLevel, ServerFrame},
};
use rusqlite::params;

pub fn publish(ctx: &mut Ctx, notice: RevocationNotice, released: bool) -> Result<()> {
    let mut set = ctx.app.revocations.lock().unwrap().clone();
    let root = &ctx.app.config.root_pubkey;
    ensure!(set.add_notice(&notice, root, now())?);
    let r = verify(&notice.revocation)?;
    if !released {
        let known: bool = ctx.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM holds WHERE nonce=?)",
            [r.id.as_str()],
            |row| row.get(0),
        )?;
        ensure!(!known);
    }
    let d = Device::load(ctx.db, &r.target_device)?;
    ensure!(
        r.v == 1
            && r.target_pubkey == d.badge.pubkey
            && r.target_role == d.badge.role
            && r.target_manager == d.badge.manager
            && set.is_revoked(&d.badge)
    );
    let mut actor = None;
    if notice.revocation.signer != *root {
        let signer = ctx.app.verify(&notice.issuer_chain)?.leaf;
        ensure!(r.issuer == Issuer::Device(signer.device_id.clone()));
        actor = Some(signer.device_id.clone());
        if signer.role == Role::A {
            let issuer = signer.device_id.as_str();
            let count: u32 = ctx.db.query_row(
                "SELECT count(*) FROM revocations WHERE issuer=? AND at>?",
                params![issuer, now() - 3600],
                |row| row.get(0),
            )?;
            if !released && count >= A_REVOCATIONS_PER_HOUR {
                ctx.db.execute(
                    "INSERT INTO holds(nonce,notice) VALUES(?,?)",
                    params![r.id.as_str(), json(&notice)?],
                )?;
                let title = format!("Revocation held #{}", ctx.db.last_insert_rowid());
                ctx.notify("held", &title, Some(d.id()), NotifyLevel::Critical)?;
                return ctx.audit(AuditKind::Revoke, actor.as_ref(), Some(d.id()), &title);
            }
            ctx.db.execute(
                "INSERT INTO revocations VALUES(?,?)",
                params![issuer, now()],
            )?;
        }
    } else {
        ensure!(r.issuer == Issuer::Root);
    }
    ctx.audit(
        AuditKind::Revoke,
        actor.as_ref(),
        Some(d.id()),
        "Device revoked",
    )?;
    ctx.notify(
        "revoked",
        "Device revoked",
        Some(d.id()),
        NotifyLevel::Critical,
    )?;
    apply(ctx, set)
}
pub fn release(ctx: &mut Ctx, x: &DeviceId, p: HeldReleaseParams) -> Result<()> {
    let doc: String = ctx.db.query_row(
        "SELECT notice FROM holds WHERE id=? AND notice IS NOT NULL",
        [p.held_id],
        |r| r.get(0),
    )?;
    // Retain the nonce as a tombstone, even for a dropped hold.
    ctx.db
        .execute("UPDATE holds SET notice=NULL WHERE id=?", [p.held_id])?;
    ctx.audit(
        AuditKind::Revoke,
        Some(x),
        None,
        if p.release {
            "Hold released"
        } else {
            "Hold dropped"
        },
    )?;
    if p.release {
        publish(ctx, serde_json::from_str(&doc)?, true)?;
    }
    Ok(())
}
pub fn restore(ctx: &mut Ctx, restore: Signed<Restore>) -> Result<()> {
    let root = &ctx.app.config.root_pubkey;
    let r = verify_by(&restore, root)?;
    let mut set = ctx.app.revocations.lock().unwrap().clone();
    ensure!(
        r.v == 1
            && r.issued_at <= now() + MAX_CLOCK_SKEW_SECS
            && set.add_restore(&restore, root)?
    );
    ctx.audit(AuditKind::Restore, None, None, "Root restore")?;
    ctx.notify("restore", "Root restore", None, NotifyLevel::Critical)?;
    apply(ctx, set)
}
fn apply(ctx: &mut Ctx, set: RevocationSet) -> Result<()> {
    put(ctx.db, "system", "revocations", &set.to_json())?;
    ctx.broadcast(ServerFrame::Revocations {
        revocations: set.notices().to_vec(),
        restores: set.restores().to_vec(),
    });
    let admission = road::admission(ctx.db)?;
    let mut rotate = false;
    for mut d in Device::all(ctx.db)? {
        // A revoked parent invalidates all chains through it, not just its own socket.
        let mut revoked = false;
        for link in &d.chain.0 {
            revoked |= set.is_revoked(&link.decode_unverified()?);
        }
        if revoked == d.revoked {
            continue;
        }
        d.revoked = revoked;
        if revoked {
            rotate |= d.holds_secret(admission);
            let id = d.id().clone();
            if let Some(key) = d.credential.take() {
                ctx.db.execute(
                    "INSERT OR REPLACE INTO retire VALUES(?,?,0,0)",
                    params![key, id.as_str()],
                )?;
                d.assignment = None;
                d.expires = 0;
            }
            ctx.db.execute(
                "UPDATE retire SET deadline=0 WHERE device=? AND revision IS NOT NULL",
                [id.as_str()],
            )?;
            ctx.db
                .execute("DELETE FROM sessions WHERE device=?", [id.as_str()])?;
            crate::mailbox::revoke(ctx, &id)?;
            ctx.after(move |s| {
                s.live.lock().unwrap().remove(&id);
                crate::mailbox::cancel(s, &id);
                s.cleanup.notify_one();
            });
        }
        d.save(ctx)?;
    }
    if rotate {
        // Commit the whole cascade and its single replacement generation together.
        rekey::prepare(ctx, admission, RekeyReason::Revocation, None)?;
    } else {
        roster::refresh_vps(ctx)?;
    }
    roster::changed(ctx)?;
    ctx.after(move |s| *s.revocations.lock().unwrap() = set);
    Ok(())
}
