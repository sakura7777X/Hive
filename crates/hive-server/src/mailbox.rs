use crate::{
    db::json,
    http::Fault,
    inbox, now,
    roster::Device,
    server_letters,
    state::{App, Ctx},
    web_auth,
};
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use hive_crypto::{Me, OpenedLetter, new_serial, open_letter, sha256_hex, verify_reply};
use hive_proto::{
    DeviceId, Nonce, Recipient, Signed,
    audit::AuditKind,
    badge::{BadgeBody, HolderKind},
    envelope::{Action, DeskReply, ErrorCode, Letter, Reply},
    files::PutParams,
    limits::{ENVELOPE_MAX_TTL_SECS, MAX_CLOCK_SKEW_SECS, RELAY_FILE_MAX},
    ui::LetterSubmit,
    ws::ServerFrame,
};
use rusqlite::params;
use std::time::Duration;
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
    data: Option<Bytes>,
    tx: oneshot::Sender<Answer>,
}
const TRANSIENT: u64 = 1 << 63;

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
    ensure!(e.action.is_server_action() == matches!(e.to, Recipient::Server));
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
pub fn send(ctx: &mut Ctx, b: &BadgeBody, client_ref: u64, letter: Letter) -> Result<()> {
    let o = open(ctx, b, &letter)?;
    let e = &o.envelope;
    let targets = match &e.to {
        Recipient::Server => {
            let reply = server_letters::execute(ctx, o)?;
            ctx.send(&b.device_id, ServerFrame::DeskReply { client_ref, reply });
            return Ok(());
        }
        Recipient::Device(id) => vec![Device::load(ctx.db, id)?],
        Recipient::Broadcast => Device::all(ctx.db)?
            .into_iter()
            .filter(|d| d.main() && !d.revoked && d.id() != &b.device_id)
            .collect(),
    };
    for target in targets {
        let backlog: u32 = ctx.db.query_row(
            "SELECT count(*) FROM mail WHERE recipient=? AND expires>=?",
            params![target.id().as_str(), now()],
            |r| r.get(0),
        )?;
        ensure!(backlog < 200, Fault(ErrorCode::Busy));
        record(ctx, &o, &target)?;
        ctx.db.execute(
            "INSERT INTO mail(sender,recipient,expires,letter,client) VALUES(?,?,?,?,?)",
            params![
                e.from.as_str(),
                target.id().as_str(),
                e.expires_at,
                json(&letter)?,
                client_ref.to_string()
            ],
        )?;
        let relay_id = ctx.db.last_insert_rowid() as u64;
        ctx.send(
            &b.device_id,
            ServerFrame::SendAck {
                client_ref,
                relay_id,
            },
        );
        ctx.send(
            target.id(),
            ServerFrame::Deliver {
                relay_id,
                letter: letter.clone(),
            },
        );
    }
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
                },
            );
        }
    }
    Ok(())
}
pub fn answer(ctx: &mut Ctx, b: &BadgeBody, id: u64, reply: Option<Signed<Reply>>) -> Result<()> {
    if id >= TRANSIENT {
        let mut map = ctx.app.waiting.lock().unwrap();
        let w = map.get(&id).context("not waiting")?;
        ensure!(w.target == b.device_id && w.expires >= now());
        let reply = reply.context("reply required")?;
        let r = verify_reply(&reply, &b.pubkey, &w.nonce)?;
        ensure!(r.from == b.device_id && r.to == w.sender && r.v == 1);
        if w.download && r.ok {
            let data = w.data.as_ref().context("no file")?;
            ensure!(r.result["sha256"] == sha256_hex(data));
        }
        let w = map.remove(&id).unwrap();
        drop(map);
        ctx.after(move |_| {
            let _ = w.tx.send(Answer {
                reply,
                data: w.data.filter(|_| r.ok),
            });
        });
    } else {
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
            ctx.send(
                &e.from,
                ServerFrame::DeliverReply {
                    client_ref: client.parse()?,
                    reply,
                },
            );
        }
    }
    ctx.audit(
        AuditKind::Exec,
        Some(&b.device_id),
        None,
        "Delivery acknowledged",
    )
}
// Binary companions carry an 8-byte big-endian relay id, never a filesystem path.
pub fn binary(app: &App, id: &DeviceId, data: Bytes) -> Result<()> {
    ensure!(data.len() >= 8 && data.len() <= RELAY_FILE_MAX as usize + 8);
    let relay = u64::from_be_bytes(data[..8].try_into()?);
    let mut map = app.waiting.lock().unwrap();
    let w = map.get_mut(&relay).context("unknown transfer")?;
    ensure!(&w.target == id && w.download && w.data.is_none() && w.expires >= now());
    w.data = Some(data.slice(8..));
    Ok(())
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

pub async fn browser(
    app: &App,
    hash: String,
    submit: LetterSubmit,
    transfer: Transfer,
) -> Result<BrowserResult> {
    let wait = Duration::from_millis(submit.wait_ms.min(30000));
    let relay_id = new_serial() | TRANSIENT;
    let _guard = Guard(app.clone(), relay_id);
    let (tx, rx) = oneshot::channel();
    let desk = app
        .tx(move |ctx| {
            let session = web_auth::session(ctx, &hash)?;
            ensure!(session.chain.is_some(), Fault(ErrorCode::Forbidden));
            let d = Device::load(ctx.db, &session.device_id)?;
            ensure!(d.badge.holder == HolderKind::Browser);
            ensure!(
                ctx.app.rate(format!("letters:{}", d.id()), 60),
                Fault(ErrorCode::RateLimited)
            );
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
                    Some(bytes)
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
                data: None,
                tx,
            };
            ctx.app.waiting.lock().unwrap().insert(relay_id, w);
            ctx.after(move |s| {
                if !s.send(&id, (ServerFrame::Deliver { relay_id, letter }, data)) {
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
        tokio::time::timeout(wait, rx)
            .await
            .context(Fault(ErrorCode::Timeout))?
            .context(Fault(ErrorCode::Unavailable))?,
    ))
}
