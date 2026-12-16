mod jobs;

pub use jobs::Completions;
pub(crate) use jobs::lookup;

use crate::{
    db::json,
    http::Fault,
    inbox, now, phone,
    roster::Device,
    server_letters,
    state::{App, Ctx},
    web_auth,
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use hive_crypto::{Me, OpenedLetter, new_serial, open_letter, sha256_hex, verify_reply};
use hive_proto::{
    DeviceId, Nonce, Recipient, Signed,
    audit::AuditKind,
    badge::{BadgeBody, HolderKind},
    envelope::{Action, DeskReply, ErrorBody, ErrorCode, Letter, Reply},
    files::PutParams,
    limits::{ENVELOPE_MAX_TTL_SECS, MAX_CLOCK_SKEW_SECS, RELAY_FILE_MAX, RELAY_SEALED_MAX},
    ui::LetterSubmit,
    ws::{NotifyLevel, ServerFrame},
};
use rusqlite::{OptionalExtension, params};
use std::{sync::Arc, time::Duration};
use time::OffsetDateTime;
use tokio::sync::oneshot;

pub struct Answer {
    pub reply: Signed<Reply>,
    pub data: Option<Bytes>,
}
pub struct Waiting {
    target: DeviceId,
    sender: DeviceId,
    nonce: Nonce,
    expires: i64,
    download: bool,
    upload: Option<String>,
    tx: oneshot::Sender<Answer>,
}
const TRANSIENT: u64 = 1 << 63;

fn decode(data: &str, max: usize) -> Result<Bytes> {
    ensure!(
        data.len() <= max.div_ceil(3) * 4,
        Fault(ErrorCode::TooLarge)
    );
    let bytes = STANDARD.decode(data).context(Fault(ErrorCode::Invalid))?;
    ensure!(bytes.len() <= max, Fault(ErrorCode::TooLarge));
    Ok(bytes.into())
}

#[test]
fn relay_limit_checks_decoded_size_even_with_equal_encoded_lengths() {
    let max = RELAY_FILE_MAX as usize;
    let mut body = "A".repeat(max.div_ceil(3) * 4 - 1);
    body.push('=');
    assert_eq!(decode(&body, max).unwrap().len(), max);
    body.pop();
    body.push('A');
    assert!(matches!(
        decode(&body, max).map_err(Fault::from),
        Err(Fault(ErrorCode::TooLarge))
    ));
}

// SQLite holds only the signed letter. Keep the opaque attachment across reconnects,
// but never past the envelope's lifetime, even if the recipient stays offline.
fn remember(ctx: &mut Ctx, id: u64, body: String, expires: i64) {
    ctx.after(move |s| {
        s.uploads.lock().unwrap().insert(id, body);
        let uploads = Arc::downgrade(&s.uploads);
        tokio::spawn(async move {
            tokio::time::sleep(remaining(expires)).await;
            if let Some(map) = uploads.upgrade() {
                map.lock().unwrap().remove(&id);
            }
        });
    });
}

fn remaining(expires: i64) -> Duration {
    // The protocol accepts a letter through the last second (expires_at >= now).
    let end = OffsetDateTime::from_unix_timestamp(expires + 1).expect("bounded envelope time");
    (end - OffsetDateTime::now_utc())
        .try_into()
        .unwrap_or_default()
}

pub fn open(ctx: &Ctx, b: &BadgeBody, letter: &Letter) -> Result<OpenedLetter> {
    let e = hive_crypto::verify_by(&letter.envelope, &b.pubkey)?;
    let t = now();
    ensure!(e.from == b.device_id);
    ensure!(e.expires_at >= t, Fault(ErrorCode::Expired));
    // Bound untrusted timestamps before the contract's signed arithmetic.
    ensure!(
        e.expires_at <= t + ENVELOPE_MAX_TTL_SECS + MAX_CLOCK_SKEW_SECS
            && e.issued_at >= t - ENVELOPE_MAX_TTL_SECS
    );
    let me = match &e.to {
        Recipient::Device(d) => Me::Device(d),
        Recipient::Broadcast => Me::Device(&b.device_id),
        Recipient::Server => Me::Server,
    };
    let o = open_letter(
        letter,
        me,
        &ctx.app.config.root_pubkey,
        &ctx.app.revocations.lock().unwrap(),
        &mut ctx.app.replay.lock().unwrap(),
        t,
    )?;
    ensure!(
        o.sender.leaf.holder == b.holder
            && o.sender.role() == b.role
            && o.sender.pubkey() == &b.pubkey
    );
    let to_server = matches!(e.to, Recipient::Server);
    ensure!(
        e.action.is_server_action() == to_server
            || (to_server && e.action == Action::RequestDecide)
    );
    ensure!(
        ctx.db.execute(
            "INSERT OR IGNORE INTO replay VALUES(?,?,?)",
            params![e.from.as_str(), e.id.as_str(), e.expires_at]
        )? == 1,
        Fault(ErrorCode::Replay)
    );
    Ok(o)
}
fn record(ctx: &mut Ctx, o: &OpenedLetter, target: &Device) -> Result<()> {
    let e = &o.envelope;
    ensure!(!target.revoked && target.badge.role != hive_proto::Role::C);
    inbox::record(ctx, o, target)?;
    let kind = match e.action {
        Action::FilesPut => AuditKind::FilePut,
        Action::FilesDelete => AuditKind::FileDelete,
        Action::FilesGet | Action::FilesList => AuditKind::FileGet,
        Action::ShellOpen => AuditKind::Shell,
        Action::RequestSubmit => AuditKind::RequestSubmit,
        Action::RequestDecide => AuditKind::RequestDecide,
        Action::GrantDeliver | Action::GrantsCreate => AuditKind::GrantCreate,
        Action::GrantsRevoke => AuditKind::GrantRevoke,
        Action::NetDisconnect => AuditKind::Disconnect,
        Action::NetReconnect => AuditKind::Reconnect,
        Action::UpdateApply => AuditKind::Update,
        _ => AuditKind::Exec,
    };
    ctx.audit(
        kind,
        Some(&e.from),
        Some(target.id()),
        &format!("Relay {:?}", e.action),
    )
}
pub fn send(
    ctx: &mut Ctx,
    b: &BadgeBody,
    client_ref: u64,
    letter: Letter,
    body_b64: Option<String>,
) -> Result<()> {
    let o = open(ctx, b, &letter)?;
    let e = &o.envelope;
    ensure!(
        body_b64.is_some() == (e.action == Action::FilesPut),
        Fault(ErrorCode::Invalid)
    );
    if let Some(body) = &body_b64 {
        decode(body, RELAY_SEALED_MAX)?;
    }
    match &e.to {
        Recipient::Server => {
            let reply = server_letters::execute(ctx, o)?;
            ctx.send(&b.device_id, ServerFrame::DeskReply { client_ref, reply });
            Ok(())
        }
        Recipient::Device(id) => {
            let target = Device::load(ctx.db, id)?;
            record(ctx, &o, &target)?;
            let relay_id = enqueue(ctx, &o, id, client_ref, &letter)?;
            if e.action == Action::ExecRun {
                jobs::track(ctx, relay_id, e, id, client_ref)?;
            }
            if let Some(body) = body_b64 {
                remember(ctx, relay_id, body, e.expires_at);
            }
            ctx.send(
                &b.device_id,
                ServerFrame::SendAck {
                    client_ref,
                    relay_id,
                },
            );
            ctx.send(
                id,
                ServerFrame::Deliver {
                    relay_id,
                    letter,
                    body_b64: None,
                },
            );
            Ok(())
        }
        // open_letter already checked action.broadcast_allowed against the signed badge.
        Recipient::Broadcast => broadcast(ctx, o, client_ref, letter),
    }
}

fn enqueue(
    ctx: &Ctx,
    o: &OpenedLetter,
    id: &DeviceId,
    client_ref: u64,
    letter: &Letter,
) -> Result<u64> {
    let e = &o.envelope;
    let backlog: u32 = ctx.db.query_row(
        "SELECT count(*) FROM mail WHERE recipient=? AND expires>=?",
        params![id.as_str(), now()],
        |r| r.get(0),
    )?;
    ensure!(backlog < 200, Fault(ErrorCode::Busy));
    ctx.db.execute(
        "INSERT INTO mail(sender,recipient,expires,letter,client) VALUES(?,?,?,?,?)",
        params![
            e.from.as_str(),
            id.as_str(),
            e.expires_at,
            json(&letter)?,
            client_ref.to_string()
        ],
    )?;
    Ok(ctx.db.last_insert_rowid() as u64)
}

fn broadcast(ctx: &mut Ctx, o: OpenedLetter, client_ref: u64, letter: Letter) -> Result<()> {
    let e = &o.envelope;
    let (kind, title) = match e.action {
        Action::NetDisconnect => (AuditKind::Disconnect, "一键断开"),
        Action::NetReconnect => (AuditKind::Reconnect, "一键恢复"),
        _ => bail!(Fault(ErrorCode::Forbidden)),
    };
    let mut deliveries = vec![];
    for d in Device::all(ctx.db)? {
        if d.main() && !d.revoked && d.id() != &e.from {
            let id = d.badge.device_id;
            let relay_id = enqueue(ctx, &o, &id, client_ref, &letter)?;
            deliveries.push((id, relay_id));
        }
    }
    ctx.audit(kind, Some(&e.from), None, title)?;
    ctx.notify("high_risk", title, Some(&e.from), NotifyLevel::Critical)?;
    // Count actual channel submissions after commit; a full channel is also queued.
    ctx.after(move |s| {
        let total = deliveries.len();
        let mut delivered = 0;
        for (id, relay_id) in deliveries {
            if s.send(
                &id,
                ServerFrame::Deliver {
                    relay_id,
                    letter: letter.clone(),
                    body_b64: None,
                },
            ) {
                delivered += 1;
            }
        }
        let reply = DeskReply {
            in_reply_to: o.envelope.id,
            ok: true,
            error: None,
            result: serde_json::json!({"delivered": delivered, "queued": total - delivered}),
        };
        s.send(
            &o.envelope.from,
            ServerFrame::DeskReply { client_ref, reply },
        );
    });
    Ok(())
}
pub fn pending(ctx: &mut Ctx, id: &DeviceId) -> Result<()> {
    let mut stmt = ctx
        .db
        .prepare("SELECT id,letter FROM mail WHERE recipient=? AND expires>=? ORDER BY id")?;
    let mut rows = stmt.query(params![id.as_str(), now()])?;
    while let Some(row) = rows.next()? {
        let letter: Letter = serde_json::from_str(&row.get::<_, String>(1)?)?;
        if ctx.app.verify(&letter.chain).is_ok() {
            ctx.send(
                id,
                ServerFrame::Deliver {
                    relay_id: row.get(0)?,
                    letter,
                    body_b64: None,
                },
            );
        }
    }
    Ok(())
}

// Resolve queued uploads at write time, not once per connection. A restart loses
// the attachment; never deliver the remaining header as an empty file.
pub fn prepare(app: &App, frame: &mut ServerFrame) -> Result<bool> {
    let ServerFrame::Deliver {
        relay_id,
        letter,
        body_b64,
    } = frame
    else {
        return Ok(true);
    };
    let e = letter.envelope.decode_unverified()?;
    if e.expires_at < now() {
        return Ok(false);
    }
    if *relay_id >= TRANSIENT {
        let mut map = app.waiting.lock().unwrap();
        let Some(waiter) = map.get_mut(relay_id) else {
            return Ok(false);
        };
        *body_b64 = waiter.upload.take();
        return Ok(true);
    }
    if e.action == Action::FilesPut {
        *body_b64 = app.uploads.lock().unwrap().get(relay_id).cloned();
        return Ok(body_b64.is_some());
    }
    Ok(true)
}

/// The connection broke while a file was being sent. Sending it again after the reconnect
/// would break that one too: a device on a slow line stayed away from the desk for minutes
/// because of one 30 MB file (2026-12-16). So this was its only chance, and the sender hears.
pub async fn undelivered(app: &App, relay_id: u64) -> Result<()> {
    app.tx(move |ctx| {
        ctx.after(move |s| {
            s.uploads.lock().unwrap().remove(&relay_id);
        });
        let row: Option<(String, String, String)> = ctx
            .db
            .query_row(
                "DELETE FROM mail WHERE id=? RETURNING sender,letter,client",
                [relay_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((sender, letter, client)) = row else {
            return Ok(()); // a browser's: it waits with a time limit of its own
        };
        let letter: Letter = serde_json::from_str(&letter)?;
        let reply = DeskReply {
            in_reply_to: letter.envelope.decode_unverified()?.id,
            ok: false,
            error: Some(ErrorBody {
                code: ErrorCode::Unavailable,
                message: "the receiving device's connection is too slow for this file".into(),
            }),
            result: serde_json::Value::Null,
        };
        ctx.send(
            &DeviceId::parse(&sender)?,
            ServerFrame::DeskReply {
                client_ref: client.parse()?,
                reply,
            },
        );
        Ok(())
    })
    .await
}

pub fn revoke(ctx: &mut Ctx, device: &DeviceId) -> Result<()> {
    jobs::revoke(ctx, device)?;
    let ids = ctx
        .db
        .prepare("DELETE FROM mail WHERE sender=?1 OR recipient=?1 RETURNING id")?
        .query_map([device.as_str()], |row| row.get::<_, u64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    ctx.after(move |s| {
        let mut uploads = s.uploads.lock().unwrap();
        for id in ids {
            uploads.remove(&id);
        }
    });
    Ok(())
}
pub fn answer(
    ctx: &mut Ctx,
    b: &BadgeBody,
    id: u64,
    reply: Option<Signed<Reply>>,
    body_b64: Option<String>,
) -> Result<()> {
    if id >= TRANSIENT {
        let mut map = ctx.app.waiting.lock().unwrap();
        let w = map.get(&id).context("not waiting")?;
        ensure!(w.target == b.device_id && w.expires >= now());
        let reply = reply.context("reply required")?;
        let r = verify_reply(&reply, &b.pubkey, &w.nonce)?;
        ensure!(r.from == b.device_id && r.to == w.sender && r.v == 1);
        ensure!(body_b64.is_some() == (w.download && r.ok));
        let data = body_b64
            .as_deref()
            .map(|s| decode(s, RELAY_FILE_MAX as usize))
            .transpose()?;
        if let Some(bytes) = &data {
            let size = r.result.get("size");
            let hash = r.result.get("sha256");
            ensure!(size.is_some() || hash.is_some());
            ensure!(size.is_none_or(|v| v == bytes.len() as u64));
            ensure!(hash.is_none_or(|v| v == &sha256_hex(bytes)));
        }
        let w = map.remove(&id).unwrap();
        drop(map);
        ctx.after(move |_| {
            let _ = w.tx.send(Answer { reply, data });
        });
    } else if !jobs::complete(ctx, b, id, reply.as_ref(), body_b64.is_some(), now())? {
        let (raw, client): (String, String) = ctx.db.query_row(
            "DELETE FROM mail WHERE id=? AND recipient=? AND expires>=? RETURNING letter,client",
            params![id, b.device_id.as_str(), now()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if let Some(reply) = reply {
            let letter: Letter = serde_json::from_str(&raw)?;
            let e = letter.envelope.decode_unverified()?;
            let r = verify_reply(&reply, &b.pubkey, &e.id)?;
            ensure!(r.from == b.device_id && r.to == e.from && r.v == 1);
            ensure!(body_b64.is_some() == (e.action == Action::FilesGet && r.ok));
            if let Some(body) = &body_b64 {
                decode(body, RELAY_SEALED_MAX)?;
            }
            if e.to != Recipient::Broadcast {
                ctx.send(
                    &e.from,
                    ServerFrame::DeliverReply {
                        client_ref: client.parse()?,
                        reply,
                        body_b64,
                    },
                );
            }
        }
        ctx.after(move |s| {
            s.uploads.lock().unwrap().remove(&id);
        });
    }
    ctx.audit(
        AuditKind::Exec,
        Some(&b.device_id),
        None,
        "Delivery acknowledged",
    )
}
pub fn cancel(app: &crate::state::AppState, id: &DeviceId) {
    app.waiting
        .lock()
        .unwrap()
        .retain(|_, w| &w.sender != id && &w.target != id);
}
pub enum BrowserResult {
    Desk(DeskReply),
    Device(Answer),
}
pub enum Transfer {
    Letter,
    Upload(Bytes),
    Download,
}
struct Guard(App, u64);
impl Drop for Guard {
    fn drop(&mut self) {
        self.0.waiting.lock().unwrap().remove(&self.1);
    }
}

/// The browser of this session, if it may send letters.
fn writer(ctx: &mut Ctx, hash: &str) -> Result<Device> {
    let session = web_auth::session(ctx, hash)?;
    ensure!(session.chain.is_some(), Fault(ErrorCode::Forbidden));
    let d = Device::load(ctx.db, &session.device_id)?;
    ensure!(d.badge.holder == HolderKind::Browser);
    ensure!(
        ctx.app.rate(format!("letters:{}", d.id()), 60),
        Fault(ErrorCode::RateLimited)
    );
    Ok(d)
}

pub async fn browser(
    app: &App,
    hash: String,
    submit: LetterSubmit,
    transfer: Transfer,
) -> Result<BrowserResult> {
    if phone::needs_card(&submit.letter) {
        ensure!(
            matches!(transfer, Transfer::Letter),
            Fault(ErrorCode::Invalid)
        );
        let reply = phone::answer(app, move |ctx| {
            let d = writer(ctx, &hash)?;
            open(ctx, &d.badge, &submit.letter)
        });
        return Ok(BrowserResult::Desk(reply.await?));
    }
    let wait = Duration::from_millis(submit.wait_ms.min(30000));
    let expires = submit.letter.envelope.decode_unverified()?.expires_at;
    let relay_id = new_serial() | TRANSIENT;
    let _guard = Guard(app.clone(), relay_id);
    let (tx, rx) = oneshot::channel();
    let desk = app
        .tx(move |ctx| {
            let d = writer(ctx, &hash)?;
            let letter = submit.letter;
            let o = open(ctx, &d.badge, &letter)?;
            let e = &o.envelope;
            let download = matches!(transfer, Transfer::Download);
            let data = match transfer {
                Transfer::Upload(bytes) => {
                    ensure!(e.action == Action::FilesPut && bytes.len() <= RELAY_FILE_MAX as usize);
                    let p: PutParams = serde_json::from_value(e.params.clone())?;
                    ensure!(
                        p.size == bytes.len() as u64
                            && p.offset == 0
                            && p.sha256 == sha256_hex(&bytes)
                            && e.body_sha256 == Some(p.sha256)
                    );
                    Some(STANDARD.encode(bytes))
                }
                Transfer::Download => {
                    ensure!(e.action == Action::FilesGet);
                    None
                }
                Transfer::Letter => {
                    ensure!(!matches!(e.action, Action::FilesGet | Action::FilesPut));
                    None
                }
            };
            let id = match &e.to {
                Recipient::Server => return Ok(Some(server_letters::execute(ctx, o)?)),
                Recipient::Device(id) => id.clone(),
                _ => bail!(Fault(ErrorCode::Forbidden)),
            };
            ensure!(
                ctx.app.live.lock().unwrap().contains_key(&id),
                Fault(ErrorCode::Unavailable)
            );
            record(ctx, &o, &Device::load(ctx.db, &id)?)?;
            let w = Waiting {
                target: id.clone(),
                sender: e.from.clone(),
                nonce: e.id.clone(),
                expires: e.expires_at,
                download,
                upload: data,
                tx,
            };
            ctx.after(move |s| {
                let mut waiting = s.waiting.lock().unwrap();
                if w.tx.is_closed() {
                    return;
                }
                waiting.insert(relay_id, w);
                drop(waiting);
                if !s.send(
                    &id,
                    ServerFrame::Deliver {
                        relay_id,
                        letter,
                        body_b64: None,
                    },
                ) {
                    s.waiting.lock().unwrap().remove(&relay_id);
                }
            });
            Ok(None)
        })
        .await?;
    if let Some(reply) = desk {
        return Ok(BrowserResult::Desk(reply));
    }
    Ok(BrowserResult::Device(
        tokio::time::timeout(wait.min(remaining(expires)), rx)
            .await
            .context(Fault(ErrorCode::Timeout))?
            .context(Fault(ErrorCode::Unavailable))?,
    ))
}
