use crate::{
    db::{all, get, put},
    enroll::{self, Entry, Ticket},
    http::{Api, Fault, ip},
    now,
    roster::Device,
    state::{App, Ctx},
};
use anyhow::{Context, Result, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use axum::{
    Json,
    extract::State,
    http::{
        HeaderMap, StatusCode,
        header::{COOKIE, SET_COOKIE},
    },
    response::{IntoResponse, Response},
};
use hive_crypto::{
    proofs::web_login_hash, rand::random_secret_b64, random_bytes, sha256_hex, verify_raw,
};
use hive_proto::{
    DeviceId, Nonce, PublicKey, SignatureBytes,
    audit::AuditKind,
    badge::HolderKind,
    envelope::{ErrorCode, WebUnbanParams},
    invite::PendingWebEnrollment,
    limits::{WEB_FIRST_LOGIN_MAX_FAILS, WEB_LOGIN_MAX_FAILS, WEB_SESSION_SECS},
    ui::{SessionInfo, WebChallenge, WebEnrollBody, WebLoginBody, web_login_message},
    ws::NotifyLevel,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

#[derive(Serialize, Deserialize)]
pub struct Browser {
    id: DeviceId,
    invite: Nonce,
    pub name: String,
    key: PublicKey,
    salt: [u8; 16],
    hash: [u8; 32],
}
fn key_id(key: &PublicKey) -> String {
    format!("key:{}", key.to_canonical())
}
fn banned(db: &Connection, subject: &str) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM failures WHERE subject=? AND banned=1)",
        [subject],
        |r| r.get(0),
    )?)
}
fn failed(ctx: &mut Ctx, address: &str, other: &str, max: u32) -> Result<()> {
    // First-login and later-login failures have different thresholds. Bans are shared.
    let counter = format!("{max}:{address}");
    let mut ban = false;
    for subject in [counter.as_str(), other] {
        if subject.is_empty() {
            continue;
        }
        let count: u32 = ctx.db.query_row(
            "INSERT INTO failures VALUES(?,1,0)
             ON CONFLICT(subject) DO UPDATE SET attempts=attempts+1 RETURNING attempts",
            [subject],
            |r| r.get(0),
        )?;
        let identity = if subject == counter { address } else { other };
        ban |= count >= max && !banned(ctx.db, identity)?;
    }
    ctx.audit(AuditKind::LoginFailed, None, None, "Login failed")?;
    if ban {
        for subject in [address, other].into_iter().filter(|s| !s.is_empty()) {
            ctx.db.execute(
                "INSERT INTO failures VALUES(?,0,1) ON CONFLICT(subject) DO UPDATE SET banned=1",
                [subject],
            )?;
        }
        if other.starts_with("key:") {
            for b in all::<Browser>(ctx.db, "browser")? {
                if key_id(&b.key) == other {
                    ctx.db
                        .execute("DELETE FROM sessions WHERE device=?", [b.id.as_str()])?;
                }
            }
        }
        ctx.audit(AuditKind::Ban, None, None, "Web login blocked")?;
        ctx.notify("ban", "Web login blocked", None, NotifyLevel::Critical)?;
    }
    Ok(())
}
pub fn unban(ctx: &mut Ctx, actor: Option<&DeviceId>, p: WebUnbanParams) -> Result<()> {
    ensure!(p.ip.is_some() || p.pubkey.is_some() || p.fingerprint.is_some());
    for s in [
        p.ip.map(|s| format!("ip:{s}")),
        p.pubkey.as_ref().map(key_id),
        p.fingerprint.map(|s| format!("fp:{s}")),
    ]
    .into_iter()
    .flatten()
    {
        ctx.db.execute(
            "DELETE FROM failures WHERE subject IN (?,?,?)",
            params![
                s,
                format!("{WEB_FIRST_LOGIN_MAX_FAILS}:{s}"),
                format!("{WEB_LOGIN_MAX_FAILS}:{s}")
            ],
        )?;
    }
    ctx.audit(AuditKind::Unban, actor, None, "Login block lifted")
}
async fn derive(app: &App, pin: String, salt: [u8; 16]) -> Api<[u8; 32]> {
    let permit = app
        .pins
        .clone()
        .try_acquire_owned()
        .map_err(|_| Fault(ErrorCode::RateLimited))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let mut out = [0; 32];
        Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::default())
            .hash_password_into(pin.as_bytes(), &salt, &mut out)
            .map_err(|_| Fault(ErrorCode::Internal))?;
        Ok(out)
    })
    .await
    .map_err(|_| Fault(ErrorCode::Internal))?
}
pub fn cookie(headers: &HeaderMap) -> Api<String> {
    headers
        .get(COOKIE)
        .and_then(|s| s.to_str().ok())
        .and_then(|s| {
            s.split(';')
                .find_map(|p| p.trim().strip_prefix("hive_session="))
        })
        .map(|s| sha256_hex(s.as_bytes()))
        .ok_or(Fault(ErrorCode::BadSignature))
}
fn cookie_value(ctx: &Ctx, token: &str, age: i64) -> String {
    format!(
        "hive_session={token}; Path=/_p/{}/; HttpOnly; Secure; SameSite=Strict; Max-Age={age}",
        ctx.app.config.web.entry_token
    )
}
pub fn session(ctx: &Ctx, hash: &str) -> Result<SessionInfo> {
    let denied = Fault(ErrorCode::BadSignature);
    let (id, expires_at): (String, i64) = ctx
        .db
        .query_row(
            "SELECT device,expires FROM sessions WHERE hash=? AND expires>?",
            params![hash, now()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .context(denied)?;
    let b: Browser = get(ctx.db, "browser", &id)?.context(denied)?;
    ensure!(!banned(ctx.db, &key_id(&b.key))?, denied);
    let chain = if let Some(d) = Device::find(ctx.db, &b.id)? {
        ensure!(
            !d.revoked && d.badge.pubkey == b.key && d.badge.holder == HolderKind::Browser,
            denied
        );
        ctx.app.verify(&d.chain).map_err(|_| denied)?;
        Some(d.chain)
    } else {
        ensure!(Entry::load(ctx, &b.invite)?.pending(), denied);
        None
    };
    Ok(SessionInfo {
        device_id: b.id,
        expires_at,
        chain,
    })
}
fn create(ctx: &mut Ctx, b: &Browser, addr: &str) -> Result<Response> {
    let token = random_secret_b64();
    let hash = sha256_hex(token.as_bytes());
    ctx.db.execute(
        "DELETE FROM failures WHERE banned=0 AND subject IN (?,?,?)",
        params![
            format!("{WEB_FIRST_LOGIN_MAX_FAILS}:{addr}"),
            format!("{WEB_LOGIN_MAX_FAILS}:{addr}"),
            key_id(&b.key)
        ],
    )?;
    ctx.db.execute(
        "INSERT INTO sessions VALUES(?,?,?)",
        params![hash, b.id.as_str(), now() + WEB_SESSION_SECS],
    )?;
    let info = session(ctx, &hash)?;
    ctx.audit(AuditKind::Login, Some(&b.id), None, "Browser signed in")?;
    Ok((
        [(SET_COOKIE, cookie_value(ctx, &token, WEB_SESSION_SECS))],
        Json(info),
    )
        .into_response())
}
pub async fn enroll_browser(
    State(app): State<App>,
    headers: HeaderMap,
    Json(body): Json<WebEnrollBody>,
) -> Api<Response> {
    let addr = format!("ip:{}", ip(&headers));
    let fp = if body.browser.fingerprint.is_empty() {
        String::new()
    } else {
        format!("fp:{}", body.browser.fingerprint)
    };
    if !app.rate(format!("first:{addr}"), 30) {
        return Err(Fault(ErrorCode::RateLimited));
    }
    let salt = random_bytes();
    let valid = (4..=12).contains(&body.pin.len())
        && body.pin.bytes().all(|b| b.is_ascii_digit())
        && matches!(body.pubkey, PublicKey::P256(_))
        && !body.proof.is_empty();
    let hash = derive(&app, body.pin, salt).await?;
    let digest = web_login_hash(&body.login_token);
    app.tx(move |ctx| {
        ensure!(
            !banned(ctx.db, &addr)?
                && !banned(ctx.db, &fp)?
                && !banned(ctx.db, &key_id(&body.pubkey))?,
            Fault(ErrorCode::Banned)
        );
        let mut matched = None;
        for e in all::<Entry>(ctx.db, "invite")? {
            if e.pending()
                && e.browser.is_none()
                && let Ticket::Web(s) = &e.ticket
            {
                let i = s.decode_unverified()?;
                if bool::from(i.login_hash.as_bytes().ct_eq(digest.as_bytes())) {
                    matched = Some((e, i.name));
                }
            }
        }
        let unique = !all::<Browser>(ctx.db, "browser")?
            .iter()
            .any(|b| b.key == body.pubkey);
        let Some((mut e, name)) = matched.filter(|_| valid && unique) else {
            failed(ctx, &addr, &fp, WEB_FIRST_LOGIN_MAX_FAILS)?;
            return Ok(None);
        };
        let b = Browser {
            id: e.device.clone(),
            invite: e.id.clone(),
            name: name.clone(),
            key: body.pubkey.clone(),
            hash,
            salt,
        };
        put(ctx.db, "browser", e.device.as_str(), &b)?;
        e.browser = Some(PendingWebEnrollment {
            invite_id: e.id.clone(),
            device_id: e.device.clone(),
            name,
            pubkey: body.pubkey,
            proof: body.proof,
            received_at: now(),
        });
        e.save(ctx)?;
        enroll::push(ctx, &e.issuer)?;
        ctx.notify(
            "web_enroll",
            "Browser awaiting approval",
            Some(&e.device),
            NotifyLevel::Warning,
        )?;
        Ok(Some(create(ctx, &b, &addr)?))
    })
    .await?
    .ok_or(Fault(ErrorCode::BadSignature))
}
#[derive(Deserialize)]
pub struct ChallengeBody {
    pubkey: PublicKey,
}
pub async fn challenge(
    State(app): State<App>,
    headers: HeaderMap,
    Json(body): Json<ChallengeBody>,
) -> Api<Json<WebChallenge>> {
    if !app.rate(format!("challenge:{}", ip(&headers)), 60) {
        return Err(Fault(ErrorCode::RateLimited));
    }
    Ok(Json(
        app.tx(move |ctx| {
            let key = key_id(&body.pubkey);
            ensure!(!banned(ctx.db, &key)?, Fault(ErrorCode::Banned));
            if banned(ctx.db, &format!("ip:{}", ip(&headers)))? {
                ensure!(
                    all::<Browser>(ctx.db, "browser")?
                        .iter()
                        .any(|b| b.key == body.pubkey),
                    Fault(ErrorCode::Banned)
                );
            }
            let nonce = random_secret_b64();
            let expires_at = now() + 120;
            ctx.db.execute(
                "INSERT INTO challenges VALUES(?,?,?)",
                params![nonce, key, expires_at],
            )?;
            Ok(WebChallenge { nonce, expires_at })
        })
        .await?,
    ))
}
pub async fn login(
    State(app): State<App>,
    headers: HeaderMap,
    Json(body): Json<WebLoginBody>,
) -> Api<Response> {
    let addr = format!("ip:{}", ip(&headers));
    let key = key_id(&body.pubkey);
    if !app.rate(format!("login:{addr}"), 60) {
        return Err(Fault(ErrorCode::RateLimited));
    }
    let registered = body.pubkey.clone();
    let browser = app
        .tx(move |ctx| {
            ensure!(
                !banned(ctx.db, &key_id(&registered))?,
                Fault(ErrorCode::Banned)
            );
            Ok(all::<Browser>(ctx.db, "browser")?
                .into_iter()
                .find(|b| b.key == registered))
        })
        .await?;
    let salt = browser.as_ref().map_or([0; 16], |b| b.salt);
    let hash = derive(&app, body.pin, salt).await?;
    let signed = SignatureBytes::parse(&body.sig)
        .is_ok_and(|sig| verify_raw(&body.pubkey, &web_login_message(&body.nonce), &sig).is_ok());
    app.tx(move |ctx| {
        ensure!(!banned(ctx.db, &key)?, Fault(ErrorCode::Banned));
        ensure!(
            browser.is_some() || !banned(ctx.db, &addr)?,
            Fault(ErrorCode::Banned)
        );
        let fresh = ctx.db.execute(
            "DELETE FROM challenges WHERE nonce=? AND key=? AND expires>?",
            params![body.nonce, key, now()],
        )? == 1;
        if let Some(b) = browser
            && bool::from(b.hash.ct_eq(&hash))
            && fresh
            && signed
        {
            return Ok(Some(create(ctx, &b, &addr)?));
        }
        failed(ctx, &addr, &key, WEB_LOGIN_MAX_FAILS)?;
        Ok(None)
    })
    .await?
    .ok_or(Fault(ErrorCode::BadSignature))
}
pub async fn logout(State(app): State<App>, headers: HeaderMap) -> Api<Response> {
    let hash = cookie(&headers)?;
    let value = app
        .tx(move |ctx| {
            let s = session(ctx, &hash)?;
            ctx.db
                .execute("DELETE FROM sessions WHERE hash=?", [hash])?;
            ctx.audit(
                AuditKind::Login,
                Some(&s.device_id),
                None,
                "Browser signed out",
            )?;
            Ok(cookie_value(ctx, "", 0))
        })
        .await?;
    Ok((StatusCode::NO_CONTENT, [(SET_COOKIE, value)]).into_response())
}
