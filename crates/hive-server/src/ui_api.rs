use crate::{
    audit, db, fallback, heartbeat,
    http::{Api, Fault},
    inbox, lights,
    mailbox::{self, BrowserResult, Transfer},
    now,
    roster::Device,
    sse,
    state::{App, Ctx},
    web_auth::{self, Browser, cookie, session},
};
use anyhow::{Context, Result};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Multipart, Path, Query, State},
    http::{HeaderMap, header::CONTENT_DISPOSITION},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use hive_proto::{
    DeviceId, Role,
    device::{DeviceView, MetricsPoint},
    envelope::ErrorCode,
    limits::RELAY_FILE_MAX,
    ui::{
        ActivityPage, DeviceDetail, Feature, InboxItem, InboxState, LetterSubmit, SessionInfo,
        Summary, Viewer, ViewerVia,
    },
};
use serde::Deserialize;

pub fn routes() -> Router<App> {
    Router::new()
        .route("/auth/enroll", post(web_auth::enroll_browser))
        .route("/auth/challenge", post(web_auth::challenge))
        .route("/auth/login", post(web_auth::login))
        .route("/auth/logout", post(web_auth::logout))
        .route("/auth/session", get(info))
        .route("/me", get(me))
        .route("/summary", get(summary))
        .route("/devices", get(devices))
        .route("/devices/{id}", get(detail))
        .route("/devices/{id}/metrics", get(metrics))
        .route("/inbox", get(requests))
        .route("/activity", get(activity))
        .route("/events", get(sse::events))
        .route("/letters", post(letters))
        .route("/download", post(download))
        .route(
            "/upload",
            post(upload).layer(DefaultBodyLimit::max(RELAY_FILE_MAX as usize + 1024 * 1024)),
        )
}
async fn read<T: Send + 'static>(
    app: App,
    h: HeaderMap,
    f: impl FnOnce(&Ctx, SessionInfo) -> Result<T> + Send + 'static,
) -> Api<Json<T>> {
    let hash = cookie(&h)?;
    Ok(Json(app.tx(move |ctx| f(ctx, session(ctx, &hash)?)).await?))
}
async fn info(State(app): State<App>, h: HeaderMap) -> Api<Json<SessionInfo>> {
    read(app, h, |_, s| Ok(s)).await
}
async fn me(State(app): State<App>, h: HeaderMap) -> Api<Json<Viewer>> {
    read(app, h, |ctx, s| {
        let b: Browser = db::get(ctx.db, "browser", s.device_id.as_str())?.context("browser")?;
        let name = Device::find(ctx.db, &s.device_id)?.map_or(b.name, |d| d.meta.name);
        Ok(Viewer {
            device_id: s.device_id,
            role: Role::X,
            name,
            via: ViewerVia::Browser,
            can_sign: s.chain.is_some(),
            features: vec![
                Feature::Dashboard,
                Feature::Map,
                Feature::Files,
                Feature::Inbox,
                Feature::Activity,
                Feature::Settings,
                Feature::Security,
            ],
        })
    })
    .await
}
pub fn overview(ctx: &Ctx) -> Result<Summary> {
    let devices = Device::all(ctx.db)?;
    let active = devices
        .iter()
        .filter(|d| !d.revoked && d.badge.holder == hive_proto::badge::HolderKind::Agent);
    let online = active
        .clone()
        .filter(|d| d.seen.is_some_and(|t| now() - t <= 180))
        .count();
    let pending = db::all::<InboxItem>(ctx.db, "inbox")?
        .iter()
        .filter(|i| i.state == InboxState::Pending && i.request.expires_at >= now())
        .count();
    Ok(Summary {
        online: online as u32,
        total: active.count() as u32,
        fallback: fallback::load(ctx.db)?.state,
        pending_inbox: pending as u32,
        alerts: db::query(
            ctx.db,
            "SELECT doc FROM notifications ORDER BY id DESC LIMIT 500",
            [],
        )?,
        server_time: now(),
    })
}
async fn summary(State(app): State<App>, h: HeaderMap) -> Api<Json<Summary>> {
    read(app, h, |ctx, _| overview(ctx)).await
}
async fn devices(State(app): State<App>, h: HeaderMap) -> Api<Json<Vec<DeviceView>>> {
    read(app, h, |ctx, s| {
        Device::all(ctx.db)?
            .iter()
            .map(|d| lights::for_viewer(ctx.db, d, &s.device_id, s.chain.is_some()))
            .collect()
    })
    .await
}
async fn detail(
    State(app): State<App>,
    h: HeaderMap,
    Path(id): Path<DeviceId>,
) -> Api<Json<DeviceDetail>> {
    read(app, h, move |ctx, s| {
        let d = Device::find(ctx.db, &id)?.context(Fault(ErrorCode::NotFound))?;
        Ok(DeviceDetail {
            device: lights::for_viewer(ctx.db, &d, &s.device_id, s.chain.is_some())?,
            history: heartbeat::history(ctx.db, id.as_str(), false)?,
            recent_activity: audit::page(
                ctx.db,
                audit::Filter {
                    device: Some(id.to_string()),
                    limit: Some(20),
                    ..Default::default()
                },
            )?
            .events,
        })
    })
    .await
}
#[derive(Deserialize)]
struct Range {
    range: Option<String>,
}
async fn metrics(
    State(app): State<App>,
    h: HeaderMap,
    Path(id): Path<DeviceId>,
    Query(q): Query<Range>,
) -> Api<Json<Vec<MetricsPoint>>> {
    read(app, h, move |ctx, _| {
        Device::find(ctx.db, &id)?.context(Fault(ErrorCode::NotFound))?;
        let long = match q.range.as_deref() {
            Some("30d") => true,
            None | Some("24h") => false,
            _ => anyhow::bail!(Fault(ErrorCode::Invalid)),
        };
        heartbeat::history(ctx.db, id.as_str(), long)
    })
    .await
}
async fn requests(State(app): State<App>, h: HeaderMap) -> Api<Json<Vec<InboxItem>>> {
    read(app, h, |ctx, s| inbox::items(ctx.db, &s.device_id, Role::X)).await
}
async fn activity(
    State(app): State<App>,
    h: HeaderMap,
    Query(q): Query<audit::Filter>,
) -> Api<Json<ActivityPage>> {
    read(app, h, move |ctx, _| audit::page(ctx.db, q)).await
}
async fn relay(app: App, h: HeaderMap, submit: LetterSubmit, transfer: Transfer) -> Api<Response> {
    let result = mailbox::browser(&app, cookie(&h)?, submit, transfer).await?;
    Ok(match result {
        BrowserResult::Desk(d) => Json(d).into_response(),
        BrowserResult::Device(a) => {
            if let Some(bytes) = a.data {
                (
                    [(CONTENT_DISPOSITION, "attachment; filename=\"download\"")],
                    bytes,
                )
                    .into_response()
            } else {
                Json(a.reply).into_response()
            }
        }
    })
}
async fn letters(
    State(app): State<App>,
    h: HeaderMap,
    Json(s): Json<LetterSubmit>,
) -> Api<Response> {
    relay(app, h, s, Transfer::Letter).await
}
async fn download(
    State(app): State<App>,
    h: HeaderMap,
    Json(s): Json<LetterSubmit>,
) -> Api<Response> {
    relay(app, h, s, Transfer::Download).await
}
async fn upload(State(app): State<App>, h: HeaderMap, mut form: Multipart) -> Api<Response> {
    let hash = cookie(&h)?;
    app.tx(move |ctx| session(ctx, &hash)).await?;
    let (mut submit, mut data) = (None, None);
    let invalid = Fault(ErrorCode::Invalid);
    while let Some(field) = form.next_field().await.map_err(|_| invalid)? {
        match field.name() {
            Some("letter") if submit.is_none() => {
                submit = Some(
                    serde_json::from_slice(&field.bytes().await.map_err(|_| invalid)?)
                        .map_err(|_| invalid)?,
                )
            }
            Some("file") if data.is_none() => {
                let bytes = field
                    .bytes()
                    .await
                    .map_err(|_| Fault(ErrorCode::TooLarge))?;
                if bytes.len() > RELAY_FILE_MAX as usize {
                    return Err(Fault(ErrorCode::TooLarge));
                }
                data = Some(bytes);
            }
            _ => return Err(invalid),
        }
    }
    relay(
        app,
        h,
        submit.ok_or(invalid)?,
        Transfer::Upload(data.ok_or(invalid)?),
    )
    .await
}
