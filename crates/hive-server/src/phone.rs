//! Phones (decision D-27): the official EasyTier app joins the main network with a pass card
//! of its own. A phone runs no agent, so it is not a [`Device`]: it has an address and a
//! card, and what the desk knows about it is what the devices report.
//!
//! The card is in the config file the owner imports; the desk keeps only its id. A lost file,
//! a card that ran out or a changed lock all end the same way: a new file (`phone.renew`).

use crate::{
    db::{all, get, put},
    fallback,
    http::Fault,
    now, rekey, road,
    roster::{self, Device},
    state::{App, Ctx},
};
use anyhow::{Context, Result, ensure};
use hive_crypto::OpenedLetter;
use hive_et::{
    cli::CredentialRequest,
    phone::{PhoneNode, render},
};
use hive_proto::{
    DeviceId, Nonce, Recipient, Role,
    audit::AuditKind,
    envelope::{
        Action, DeskReply, ErrorBody, ErrorCode, Letter, PhoneAddParams, PhoneConfig, PhoneParams,
    },
    limits::{GREEN_WITHIN_SECS, PHONE_CARD_TTL_SECS, PHONE_WARN_BEFORE_SECS, PHONES_MAX},
    net::{OWN_GROUP, RoadAdmission},
    ui::{PhoneList, PhoneState, PhoneView},
    ws::NotifyLevel,
};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const BUCKET: &str = "phone";

#[derive(Serialize, Deserialize)]
pub struct Phone {
    pub id: DeviceId,
    pub name: String,
    /// With prefix.
    pub ipv4: String,
    /// `None` after a rekey: every card of the old network is void.
    credential: Option<String>,
    expires: i64,
    added_at: i64,
    /// The owner was told that the card is about to run out.
    warned: bool,
}

pub fn list(db: &Connection) -> Result<Vec<Phone>> {
    all(db, BUCKET)
}

impl Phone {
    fn save(&self, db: &Connection) -> Result<()> {
        put(db, BUCKET, self.id.as_str(), self)
    }

    fn view(&self, devices: &[Device]) -> PhoneView {
        let t = now();
        let state = if self.credential.is_none() {
            PhoneState::Reimport
        } else if self.expires <= t {
            PhoneState::Expired
        } else {
            PhoneState::Ready
        };
        let recent: Vec<&Device> = devices
            .iter()
            .filter(|d| !d.revoked && d.seen.is_some_and(|s| t - s <= GREEN_WITHIN_SECS))
            .collect();
        PhoneView {
            id: self.id.clone(),
            name: self.name.clone(),
            ipv4: self.ipv4.split('/').next().unwrap_or_default().into(),
            added_at: self.added_at,
            expires_at: self.expires,
            state,
            online: state == PhoneState::Ready && fallback::phone_is_on(&self.id, &recent),
        }
    }
}

pub fn view(ctx: &Ctx) -> Result<PhoneList> {
    let devices = Device::all(ctx.db)?;
    Ok(PhoneList {
        available: road::admission(ctx.db)? == RoadAdmission::Credential,
        phones: list(ctx.db)?.iter().map(|p| p.view(&devices)).collect(),
    })
}

/// A card that must stop working now.
fn void(ctx: &mut Ctx, card: &str, phone: &DeviceId) -> Result<()> {
    ctx.db.execute(
        "INSERT OR REPLACE INTO retire VALUES(?,?,0,0)",
        params![card, phone.as_str()],
    )?;
    ctx.after(|s| s.cleanup.notify_one());
    Ok(())
}

/// A rekey voids every card. Returns how many phones need a new file now.
pub fn lock_changed(ctx: &mut Ctx) -> Result<usize> {
    let mut waiting = 0;
    for mut p in list(ctx.db)? {
        if let Some(card) = p.credential.take() {
            void(ctx, &card, &p.id)?;
            p.save(ctx.db)?;
            waiting += 1;
        }
    }
    Ok(waiting)
}

/// Told once, two weeks ahead: only the owner can import the new file.
pub fn remind(ctx: &mut Ctx) -> Result<()> {
    let t = now();
    for mut p in list(ctx.db)? {
        if p.credential.is_none() || p.warned || p.expires - t > PHONE_WARN_BEFORE_SECS {
            continue;
        }
        p.warned = true;
        p.save(ctx.db)?;
        let days = (p.expires - t).max(0) / 86_400;
        let title = format!(
            "手机“{}”的配置还有 {days} 天到期：到设置里重新生成，再导入一次",
            p.name
        );
        ctx.notify("phone_expiring", &title, None, NotifyLevel::Warning)?;
    }
    Ok(())
}

pub fn remove(ctx: &mut Ctx, actor: &DeviceId, params: PhoneParams) -> Result<()> {
    let p: Phone =
        get(ctx.db, BUCKET, params.phone.as_str())?.context(Fault(ErrorCode::NotFound))?;
    if let Some(card) = &p.credential {
        void(ctx, card, &p.id)?;
    }
    ctx.db.execute(
        "DELETE FROM records WHERE bucket=? AND id=?",
        [BUCKET, p.id.as_str()],
    )?;
    ctx.audit(
        AuditKind::Revoke,
        Some(actor),
        Some(&p.id),
        &format!("Phone {:?} removed", p.name),
    )
}

// ---------------------------------------------------------------- giving out a card

/// Cards come from EasyTier, which cannot be asked inside a database transaction, so these
/// two actions do not go through `server_letters::execute`.
pub fn needs_card(letter: &Letter) -> bool {
    letter.envelope.decode_unverified().is_ok_and(|e| {
        matches!(e.to, Recipient::Server)
            && matches!(e.action, Action::PhoneAdd | Action::PhoneRenew)
    })
}

enum Want {
    Add(String),
    Renew(DeviceId),
}

struct Job {
    want: Want,
    actor: DeviceId,
    reply_to: Nonce,
    /// Our id of the card being made; already in `retire`, so an interrupted job leaves no
    /// untracked card behind (as in `AppState::provision`).
    card: String,
    generation: u64,
}

/// Something the owner can act on; nothing was changed.
fn refusal(in_reply_to: Nonce, message: &str) -> DeskReply {
    DeskReply {
        in_reply_to,
        ok: false,
        error: Some(ErrorBody {
            code: ErrorCode::Conflict,
            message: message.into(),
        }),
        result: serde_json::Value::Null,
    }
}

const LOCK_CHANGING: &str = "正在换锁，请过一两分钟再试";
const TOO_MANY: &str = "手机数量到上限了，先移除不用的";

/// Answer `phone.add` or `phone.renew`. `open` checks the letter inside the transaction.
pub async fn answer(
    app: &App,
    open: impl FnOnce(&mut Ctx) -> Result<OpenedLetter> + Send + 'static,
) -> Result<DeskReply> {
    let job = app.tx(move |ctx| {
        let letter = open(ctx)?;
        reserve(ctx, letter)
    });
    let job = match job.await? {
        Ok(job) => job,
        Err(reply) => return Ok(reply),
    };
    let request = CredentialRequest {
        credential_id: job.card.clone(),
        ttl_secs: PHONE_CARD_TTL_SECS as u64,
        allow_relay: false,
        groups: vec![OWN_GROUP.into()],
        // EasyTier lets only the oldest connection of a single-use card in. A phone changes
        // between Wi-Fi and mobile data all the time and would wait for its own old
        // connection to time out.
        reusable: true,
    };
    match app.road.issue(request).await {
        Ok(secret) => app.tx(move |ctx| finish(ctx, job, &secret)).await,
        Err(_) => {
            tracing::warn!("no pass card for a phone");
            Ok(refusal(job.reply_to, "暂时发不出过路卡，请过一会儿再试"))
        }
    }
}

fn reserve(ctx: &mut Ctx, letter: OpenedLetter) -> Result<Result<Job, DeskReply>> {
    let sender = &letter.sender.leaf;
    ensure!(
        matches!(sender.role, Role::A | Role::X),
        Fault(ErrorCode::Forbidden)
    );
    let e = letter.envelope;
    let want = if e.action == Action::PhoneAdd {
        let name = serde_json::from_value::<PhoneAddParams>(e.params)?.name;
        let name = name.trim();
        ensure!(
            (1..=32).contains(&name.chars().count()) && !name.chars().any(char::is_control),
            Fault(ErrorCode::Invalid)
        );
        Want::Add(name.to_string())
    } else {
        let id = serde_json::from_value::<PhoneParams>(e.params)?.phone;
        get::<Phone>(ctx.db, BUCKET, id.as_str())?.context(Fault(ErrorCode::NotFound))?;
        Want::Renew(id)
    };
    let refused = if road::admission(ctx.db)? != RoadAdmission::Credential {
        Some("现在用的是共享密码，手机只能用过路卡入网。先把入网方式切回过路卡")
    } else if rekey::waiting(ctx.db)? {
        Some(LOCK_CHANGING)
    } else if matches!(want, Want::Add(_)) && list(ctx.db)?.len() >= PHONES_MAX {
        Some(TOO_MANY)
    } else {
        None
    };
    if let Some(why) = refused {
        return Ok(Err(refusal(e.id, why)));
    }
    let card = Uuid::new_v4().to_string();
    ctx.db.execute(
        "INSERT INTO retire VALUES(?,?,?,NULL)",
        params![card, BUCKET, now() + 120],
    )?;
    Ok(Ok(Job {
        want,
        actor: sender.device_id.clone(),
        reply_to: e.id,
        card,
        generation: road::generation(ctx.db)?,
    }))
}

fn finish(ctx: &mut Ctx, job: Job, secret: &str) -> Result<DeskReply> {
    let found = match &job.want {
        Want::Add(_) => None,
        Want::Renew(id) => get::<Phone>(ctx.db, BUCKET, id.as_str())?,
    };
    // Things may have changed while EasyTier was asked.
    let refused = if road::generation(ctx.db)? != job.generation || rekey::waiting(ctx.db)? {
        Some(LOCK_CHANGING)
    } else {
        match &job.want {
            Want::Add(_) if list(ctx.db)?.len() >= PHONES_MAX => Some(TOO_MANY),
            Want::Renew(_) if found.is_none() => Some("这台手机已经被移除了"),
            _ => None,
        }
    };
    if let Some(why) = refused {
        void(ctx, &job.card, &job.actor)?;
        return Ok(refusal(job.reply_to, why));
    }
    ensure!(
        ctx.db.execute(
            "DELETE FROM retire WHERE credential=? AND deadline>? AND revision IS NULL",
            params![job.card, now()]
        )? == 1,
        Fault(ErrorCode::Timeout)
    );
    let t = now();
    let (phone, summary) = match (job.want, found) {
        (Want::Renew(_), Some(mut p)) => {
            // The old file stops working: it may be lost, and the new one is imported now.
            if let Some(old) = p.credential.replace(job.card) {
                void(ctx, &old, &p.id)?;
            }
            p.expires = t + PHONE_CARD_TTL_SECS;
            p.warned = false;
            (p, "got a new pass card")
        }
        (Want::Add(name), _) => {
            let p = Phone {
                id: free_id(ctx)?,
                name,
                ipv4: roster::free_address(ctx, false)?,
                credential: Some(job.card),
                expires: t + PHONE_CARD_TTL_SECS,
                added_at: t,
                warned: false,
            };
            (p, "added")
        }
        (Want::Renew(_), None) => unreachable!("refused above"),
    };
    phone.save(ctx.db)?;
    ctx.audit(
        AuditKind::Enroll,
        Some(&job.actor),
        Some(&phone.id),
        &format!("Phone {:?} {summary}", phone.name),
    )?;
    let (network_name, _): (String, String) =
        get(ctx.db, "system", "main")?.context("missing network")?;
    let config = render(&PhoneNode {
        hostname: phone.id.as_str(),
        network_name: &network_name,
        ipv4: &phone.ipv4,
        peers: &roster::bootstrap_peers(ctx, false, true)?,
        card: secret,
    })?;
    let result = PhoneConfig {
        phone: phone.view(&[]),
        file_name: format!("hive-{}.toml", phone.id),
        config: config.to_string(),
    };
    Ok(DeskReply {
        in_reply_to: job.reply_to,
        ok: true,
        error: None,
        result: serde_json::to_value(result)?,
    })
}

fn free_id(ctx: &Ctx) -> Result<DeviceId> {
    for _ in 0..100 {
        let [a, b] = hive_crypto::random_bytes::<2>();
        let id = DeviceId::parse(&format!("phone-{a:02x}{b:02x}"))?;
        if Device::find(ctx.db, &id)?.is_none()
            && get::<Phone>(ctx.db, BUCKET, id.as_str())?.is_none()
        {
            return Ok(id);
        }
    }
    anyhow::bail!("no free phone id")
}
