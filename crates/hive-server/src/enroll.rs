use crate::{
    db::{all, get, put},
    http::{Api, Fault, ip},
    now,
    roster::{self, Device},
    state::{App, Channel, Ctx},
};
use anyhow::{Context, Result, ensure};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use hive_crypto::verify_by;
use hive_proto::{
    DeviceId, Nonce, PublicKey, Role, Signed,
    audit::AuditKind,
    badge::{BadgeBody, BadgeChain, HolderKind, Issuer},
    envelope::ErrorCode,
    invite::{
        EnrollRequest, EnrollState, Invite, PendingEnrollment, PendingWebEnrollment, WebInvite,
    },
    limits::{BADGE_RENEW_BEFORE_SECS, MAX_CLOCK_SKEW_SECS},
    ws::{NotifyLevel, ServerFrame},
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

#[derive(Serialize, Deserialize)]
pub enum Ticket {
    Agent(Signed<Invite>),
    Web(Signed<WebInvite>),
}
#[derive(Serialize, Deserialize)]
pub struct Entry {
    pub id: Nonce,
    pub device: DeviceId,
    pub issuer: DeviceId,
    pub expires: i64,
    pub ticket: Ticket,
    pub agent: Option<PendingEnrollment>,
    pub browser: Option<PendingWebEnrollment>,
    pub done: bool,
    pub rejected: bool,
}
impl Entry {
    pub fn save(&self, ctx: &Ctx) -> Result<()> {
        put(ctx.db, "invite", self.id.as_str(), self)
    }
    pub fn load(ctx: &Ctx, id: &Nonce) -> Result<Self> {
        get(ctx.db, "invite", id.as_str())?.context(Fault(ErrorCode::NotFound))
    }
    pub fn pending(&self) -> bool {
        !self.done && self.expires >= now()
    }
}
pub fn register(ctx: &mut Ctx, a: &BadgeBody, ticket: Ticket) -> Result<()> {
    ensure!(a.role == Role::A);
    let (id, device, issuer, expires, issued) = match &ticket {
        Ticket::Agent(s) => {
            let i = verify_by(s, &a.pubkey)?;
            ensure!(i.v == 1 && matches!(i.role, Role::X | Role::B | Role::D | Role::S));
            (i.id, i.device_id, i.issuer, i.expires_at, i.issued_at)
        }
        Ticket::Web(s) => {
            let i = verify_by(s, &a.pubkey)?;
            ensure!(
                i.v == 1
                    && i.login_hash.len() == 64
                    && i.login_hash.bytes().all(|v| v.is_ascii_hexdigit())
            );
            for e in all::<Entry>(ctx.db, "invite")? {
                if let Ticket::Web(old) = e.ticket {
                    ensure!(!bool::from(
                        old.decode_unverified()?
                            .login_hash
                            .as_bytes()
                            .ct_eq(i.login_hash.as_bytes())
                    ));
                }
            }
            (i.id, i.device_id, i.issuer, i.expires_at, i.issued_at)
        }
    };
    ensure!(
        issuer == a.device_id
            && issued <= now() + MAX_CLOCK_SKEW_SECS
            && expires > now()
            && expires > issued
    );
    ensure!(
        Device::find(ctx.db, &device)?.is_none()
            && !all::<Entry>(ctx.db, "invite")?.iter().any(|e| e.id == id
                || (e.device == device && !e.rejected && (e.pending() || e.browser.is_some()))),
        Fault(ErrorCode::Conflict)
    );
    ctx.audit(
        AuditKind::Enroll,
        Some(&issuer),
        Some(&device),
        "Invitation registered",
    )?;
    Entry {
        id,
        device,
        issuer,
        expires,
        ticket,
        agent: None,
        browser: None,
        done: false,
        rejected: false,
    }
    .save(ctx)
}
pub fn push(ctx: &mut Ctx, id: &DeviceId) -> Result<()> {
    let mut devices = vec![];
    let mut browsers = vec![];
    for e in all::<Entry>(ctx.db, "invite")? {
        if &e.issuer == id && e.pending() {
            devices.extend(e.agent);
            browsers.extend(e.browser);
        }
    }
    if !devices.is_empty() || !browsers.is_empty() {
        ctx.send(id, ServerFrame::EnrollPending { devices, browsers });
    }
    let chains: Vec<_> = Device::all(ctx.db)?
        .into_iter()
        .filter(|d| {
            !d.revoked
                && d.badge.issuer == Issuer::Device(id.clone())
                && d.badge.valid_until - now() < BADGE_RENEW_BEFORE_SECS
        })
        .map(|d| d.chain)
        .collect();
    if !chains.is_empty() {
        ctx.send(id, ServerFrame::RenewPending { chains });
    }
    Ok(())
}
pub async fn enroll(
    State(app): State<App>,
    headers: HeaderMap,
    Json(req): Json<EnrollRequest>,
) -> Api<Json<EnrollState>> {
    if !app.rate(format!("enroll:{}", ip(&headers)), 30) {
        return Err(Fault(ErrorCode::RateLimited));
    }
    Ok(Json(
        app.tx(move |ctx| {
            let mut e = Entry::load(ctx, &req.invite_id)?;
            ensure!(e.pending() && e.agent.is_none(), Fault(ErrorCode::Conflict));
            let Ticket::Agent(invite) = &e.ticket else {
                anyhow::bail!(Fault(ErrorCode::Forbidden))
            };
            ensure!(
                req.v == 1
                    && req.device_id == e.device
                    && matches!(req.pubkey, PublicKey::Ed25519(_))
                    && !req.proof.is_empty(),
                Fault(ErrorCode::Invalid)
            );
            e.agent = Some(PendingEnrollment {
                invite: invite.clone(),
                request: req,
                received_at: now(),
            });
            e.save(ctx)?;
            push(ctx, &e.issuer)?;
            ctx.audit(
                AuditKind::Enroll,
                None,
                Some(&e.device),
                "Enrollment pending",
            )?;
            ctx.notify(
                "enroll",
                "New device awaiting approval",
                Some(&e.device),
                NotifyLevel::Warning,
            )?;
            Ok(EnrollState::Pending)
        })
        .await?,
    ))
}
#[derive(Deserialize)]
pub struct Proof {
    proof: String,
}
pub async fn poll(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Nonce>,
    Query(p): Query<Proof>,
) -> Api<Json<EnrollState>> {
    if !app.rate(format!("poll:{}", ip(&headers)), 30) {
        return Err(Fault(ErrorCode::RateLimited));
    }
    Ok(Json(
        app.tx(move |ctx| {
            let e = Entry::load(ctx, &id)?;
            let req = e.agent.context(Fault(ErrorCode::Forbidden))?.request;
            ensure!(
                bool::from(req.proof.as_bytes().ct_eq(p.proof.as_bytes())),
                Fault(ErrorCode::Forbidden)
            );
            if e.rejected {
                return Ok(EnrollState::Rejected {
                    reason: "Rejected".into(),
                });
            }
            if !e.done {
                // Only an invite nobody approved runs out: one approved in time is still
                // collected after its expiry (a device switched off right after enrolling).
                return Ok(if e.expires < now() {
                    EnrollState::Expired
                } else {
                    EnrollState::Pending
                });
            }
            let d = Device::load(ctx.db, &req.device_id)?;
            // Approved, then revoked (or the id went to another key) before the device came
            // to collect: a final answer, so it stops asking instead of retrying forever.
            if d.revoked
                || d.badge.pubkey != req.pubkey
                || d.badge.enc_pubkey != Some(req.enc_pubkey)
            {
                return Ok(EnrollState::Rejected {
                    reason: "revoked".into(),
                });
            }
            ctx.app.verify(&d.chain)?;
            Ok(EnrollState::Issued {
                assignments: d.assignments(),
                chain: d.chain,
            })
        })
        .await?,
    ))
}
pub async fn issue(
    app: &App,
    a: BadgeBody,
    tx: Channel,
    id: Nonce,
    chain: BadgeChain,
    web: bool,
) -> Result<()> {
    let key = id.clone();
    let chain_check = chain.clone();
    app.provision(
        move |ctx| {
            ctx.app.current(&a.device_id, &tx)?;
            let e = Entry::load(ctx, &key)?;
            ensure!(
                e.pending()
                    && a.role == Role::A
                    && a.device_id == e.issuer
                    && Device::find(ctx.db, &e.device)?.is_none()
            );
            let v = ctx.app.verify(&chain_check)?;
            ensure!(
                v.issuers
                    .first()
                    .is_some_and(|i| i.pubkey == a.pubkey && i.device_id == a.device_id)
                    && v.leaf.device_id == e.device
            );
            let b = v.leaf;
            if web {
                let req = e.browser.context("not pending")?;
                ensure!(
                    b.holder == HolderKind::Browser
                        && b.role == Role::X
                        && b.pubkey == req.pubkey
                        && b.enc_pubkey.is_none()
                );
            } else {
                let p = e.agent.context("not pending")?;
                let invite = verify_by(&p.invite, &a.pubkey)?;
                ensure!(
                    b.holder == HolderKind::Agent
                        && b.role == invite.role
                        && b.pubkey == p.request.pubkey
                        && b.enc_pubkey == Some(p.request.enc_pubkey)
                );
            }
            Ok(b)
        },
        move |ctx, b, card| {
            let mut e = Entry::load(ctx, &id)?;
            let mut d = Device::register(ctx, b, chain)?;
            if let Some(p) = &e.agent {
                d.platform = p.request.platform;
                d.hostname = Some(p.request.hostname.clone());
                d.version = Some(p.request.agent_version.clone());
                d.assign(ctx, card)?;
            } else {
                d.platform = hive_proto::ids::Platform::Web;
            }
            d.save(ctx)?;
            e.done = true;
            e.save(ctx)?;
            roster::changed(ctx)?;
            ctx.audit(
                AuditKind::BadgeIssue,
                Some(&e.issuer),
                Some(&e.device),
                "Badge issued",
            )
        },
    )
    .await
}
pub fn reject(ctx: &mut Ctx, a: &BadgeBody, id: Nonce) -> Result<()> {
    let mut e = Entry::load(ctx, &id)?;
    ensure!(
        a.role == Role::A
            && a.device_id == e.issuer
            && e.pending()
            && (e.agent.is_some() || e.browser.is_some())
    );
    e.done = true;
    e.rejected = true;
    e.save(ctx)?;
    if e.browser.is_some() {
        ctx.db
            .execute("DELETE FROM sessions WHERE device=?", [e.device.as_str()])?;
        ctx.db.execute(
            "DELETE FROM records WHERE bucket='browser' AND id=?",
            [e.device.as_str()],
        )?;
    }
    ctx.audit(
        AuditKind::Denied,
        Some(&e.issuer),
        Some(&e.device),
        "Enrollment rejected",
    )
}
pub fn renew(ctx: &mut Ctx, a: &BadgeBody, chain: BadgeChain) -> Result<()> {
    let v = ctx.app.verify(&chain)?;
    ensure!(a.role == Role::A && v.issuers.first().is_some_and(|i| i.pubkey == a.pubkey));
    let mut d = Device::load(ctx.db, v.device_id())?;
    d.matches(&v.leaf)?;
    ensure!(d.badge.issuer == v.leaf.issuer && v.leaf.valid_until > d.badge.valid_until);
    d.badge = v.leaf;
    d.chain = chain.clone();
    d.save(ctx)?;
    ctx.send(d.id(), ServerFrame::BadgeRenewed { chain });
    ctx.audit(
        AuditKind::BadgeIssue,
        Some(&a.device_id),
        Some(d.id()),
        "Badge renewed",
    )
}
