//! Command routing outlives submission, but never makes a command deliverable.
//! Keep only correlation data in SQLite, not command output or another letter.

use crate::{http::Fault, now, state::Ctx};
use anyhow::{Context, Result, ensure};
use hive_crypto::verify_reply;
use hive_proto::{
    DeviceId, Nonce, Signed,
    badge::BadgeBody,
    envelope::{Envelope, ErrorCode, Reply},
    exec::{ExecParams, ExecResultParams},
    ws::ServerFrame,
};
use rusqlite::{OptionalExtension, params};
use std::collections::VecDeque;

struct Completion {
    caller: DeviceId,
    target: DeviceId,
    nonce: Nonce,
    until: i64,
    reply: Signed<Reply>,
}

/// Short, bounded reconnect cache. Never copied into database backups.
#[derive(Default)]
pub struct Completions(VecDeque<Completion>);

impl Completions {
    pub fn expire(&mut self, at: i64) {
        self.0.retain(|r| r.until >= at);
    }

    fn find(&self, caller: &DeviceId, nonce: &Nonce, at: i64) -> Option<&Signed<Reply>> {
        self.0
            .iter()
            .find(|r| r.until >= at && &r.caller == caller && &r.nonce == nonce)
            .map(|r| &r.reply)
    }
}

pub(super) fn track(
    ctx: &Ctx,
    relay: u64,
    e: &Envelope,
    target: &DeviceId,
    client: u64,
) -> Result<()> {
    let p: ExecParams = serde_json::from_value(e.params.clone())?;
    let until = e
        .expires_at
        .checked_add(i64::try_from(p.reply_window_secs())?)
        .context(Fault(ErrorCode::Invalid))?;
    ensure!(
        ctx.app
            .completions
            .lock()
            .unwrap()
            .find(&e.from, &e.id, now())
            .is_none(),
        Fault(ErrorCode::Replay)
    );
    let active: usize = ctx.db.query_row(
        "SELECT count(*) FROM exec_wait WHERE recipient=? AND expires>=?",
        params![target.as_str(), now()],
        |r| r.get(0),
    )?;
    ensure!(active < 200, Fault(ErrorCode::Busy));
    ctx.db.execute(
        "INSERT INTO exec_wait(relay,sender,recipient,nonce,client,expires) VALUES(?,?,?,?,?,?)",
        params![
            relay,
            e.from.as_str(),
            target.as_str(),
            e.id.as_str(),
            client.to_string(),
            until
        ],
    )?;
    Ok(())
}

pub(super) fn complete(
    ctx: &mut Ctx,
    target: &BadgeBody,
    relay: u64,
    reply: Option<&Signed<Reply>>,
    has_body: bool,
    at: i64,
) -> Result<bool> {
    let route: Option<(String, String, String)> = ctx.db.query_row(
        "SELECT sender,nonce,client FROM exec_wait WHERE relay=? AND recipient=? AND expires>=?",
        params![relay, target.device_id.as_str(), at],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    ).optional()?;
    let Some((caller, nonce, client)) = route else {
        return Ok(false);
    };
    let caller = DeviceId::parse(&caller)?;
    let nonce = Nonce::parse(&nonce)?;
    let reply = reply.context(Fault(ErrorCode::Invalid))?;
    let r = verify_reply(reply, &target.pubkey, &nonce)?;
    ensure!(!has_body && r.v == 1 && r.from == target.device_id && r.to == caller);
    ctx.db
        .execute("DELETE FROM exec_wait WHERE relay=?", [relay])?;
    ctx.db.execute("DELETE FROM mail WHERE id=?", [relay])?;
    let client_ref = client.parse()?;
    let result = Completion {
        caller: caller.clone(),
        target: r.from,
        nonce,
        until: at + 300,
        reply: reply.clone(),
    };
    ctx.after(move |app| {
        let mut cache = app.completions.lock().unwrap();
        if cache.0.len() >= 64 {
            cache.0.pop_front();
        }
        cache.0.push_back(result);
    });
    ctx.send(
        &caller,
        ServerFrame::DeliverReply {
            client_ref,
            reply: reply.clone(),
            body_b64: None,
        },
    );
    Ok(true)
}

pub(crate) fn lookup(
    ctx: &Ctx,
    caller: &DeviceId,
    p: ExecResultParams,
    at: i64,
) -> Result<Option<Signed<Reply>>> {
    if let Some(reply) = ctx
        .app
        .completions
        .lock()
        .unwrap()
        .find(caller, &p.exec_id, at)
    {
        return Ok(Some(reply.clone()));
    }
    let active: bool = ctx.db.query_row(
        "SELECT EXISTS(SELECT 1 FROM exec_wait WHERE sender=? AND nonce=? AND expires>=?)",
        params![caller.as_str(), p.exec_id.as_str(), at],
        |r| r.get(0),
    )?;
    ensure!(active, Fault(ErrorCode::NotFound));
    Ok(None)
}

pub(super) fn revoke(ctx: &mut Ctx, device: &DeviceId) -> Result<()> {
    ctx.db.execute(
        "DELETE FROM exec_wait WHERE sender=?1 OR recipient=?1",
        [device.as_str()],
    )?;
    let id = device.clone();
    ctx.after(move |app| {
        app.completions
            .lock()
            .unwrap()
            .0
            .retain(|r| r.caller != id && r.target != id);
    });
    Ok(())
}
