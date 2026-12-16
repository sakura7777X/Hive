use crate::{
    audit, db, fallback, heartbeat, holds,
    http::{Api, Fault},
    inbox, lights,
    mailbox::{self, BrowserResult, Transfer},
    now,
    roster::Device,
    sse,
    state::{App, Ctx},
    web_auth::{self, Browser, cookie, session},
};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{DefaultBodyLimit, FromRequestParts, Multipart, Path, Query, State},
    http::{HeaderMap, Request, header::CONTENT_DISPOSITION, request::Parts},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use hive_proto::{
    DeviceId, Role,
    device::{DeviceView, MetricsPoint},
    envelope::ErrorCode,
    limits::RELAY_FILE_MAX,
    ui::{
        ActivityPage, DeviceDetail, Feature, HeldItem, InboxItem, InboxState, LetterSubmit,
        NetworkView, PhoneList, SessionInfo, Summary, Viewer, ViewerVia,
    },
    ws::ServerFrame,
};
use serde::Deserialize;
use tower::ServiceExt;

fn reads() -> Router<App> {
    Router::new()
        .route("/me", get(me))
        .route("/summary", get(summary))
        .route("/network", get(network))
        .route("/phones", get(phones))
        .route("/devices", get(devices))
        .route("/devices/{id}", get(detail))
        .route("/devices/{id}/metrics", get(metrics))
        .route("/inbox", get(requests))
        .route("/holds", get(held))
        .route("/activity", get(activity))
}

pub fn routes() -> Router<App> {
    reads()
        .route("/auth/entry", get(web_auth::entry))
        .route("/auth/enroll", post(web_auth::enroll_browser))
        .route("/auth/challenge", post(web_auth::challenge))
        .route("/auth/login", post(web_auth::login))
        .route("/auth/logout", post(web_auth::logout))
        .route("/auth/session", get(info))
        .route("/events", get(sse::events))
        .route("/letters", post(letters))
        .route("/download", post(download))
        .route(
            "/upload",
            post(upload).layer(DefaultBodyLimit::max(RELAY_FILE_MAX as usize + 1024 * 1024)),
        )
}

// Only this in-process GET router can set a device identity. External requests
// cannot supply an extension, and this router has no auth, SSE or write routes.
pub async fn query(app: &App, id: DeviceId, query_ref: u64, path: String) -> ServerFrame {
    let missing = || ServerFrame::UiAnswer {
        query_ref,
        status: 404,
        body: serde_json::json!(Fault(ErrorCode::NotFound).body()),
    };
    let Some(uri) = path.strip_prefix("/ui/v1").filter(|p| p.starts_with('/')) else {
        return missing();
    };
    let Ok(req) = Request::get(uri)
        .extension(Reader::Device(id))
        .body(Body::empty())
    else {
        return missing();
    };
    let response = reads().with_state(app.clone()).oneshot(req).await.unwrap();
    let status = response.status().as_u16();
    if status == 404 {
        return missing();
    }
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap_or_default();
    match serde_json::from_slice(&bytes) {
        Ok(body) => ServerFrame::UiAnswer {
            query_ref,
            status,
            body,
        },
        Err(_) => ServerFrame::UiAnswer {
            query_ref,
            status: 422,
            body: serde_json::json!(Fault(ErrorCode::Invalid).body()),
        },
    }
}

#[derive(Clone)]
pub enum Reader {
    Browser(String),
    Device(DeviceId),
}
impl FromRequestParts<App> for Reader {
    type Rejection = Fault;
    async fn from_request_parts(parts: &mut Parts, _: &App) -> Api<Self> {
        match parts.extensions.get::<Self>() {
            Some(reader) => Ok(reader.clone()),
            None => Ok(Self::Browser(cookie(&parts.headers)?)),
        }
    }
}
impl Reader {
    pub fn viewer(&self, ctx: &Ctx) -> Result<Viewer> {
        let (device_id, role, name, via, can_sign) = match self {
            Self::Device(id) => {
                let d = Device::load(ctx.db, id)?;
                ensure!(d.main() && !d.revoked);
                ctx.app.verify(&d.chain)?;
                (
                    id.clone(),
                    d.badge.role,
                    d.meta.name,
                    ViewerVia::Agent,
                    true,
                )
            }
            Self::Browser(hash) => {
                let s = session(ctx, hash)?;
                let b: Browser =
                    db::get(ctx.db, "browser", s.device_id.as_str())?.context("browser")?;
                let name = Device::find(ctx.db, &s.device_id)?.map_or(b.name, |d| d.meta.name);
                (
                    s.device_id,
                    Role::X,
                    name,
                    ViewerVia::Browser,
                    s.chain.is_some(),
                )
            }
        };
        let mut features = vec![
            Feature::Dashboard,
            Feature::Map,
            Feature::Files,
            Feature::Inbox,
            Feature::Activity,
        ];
        if role == Role::X && via == ViewerVia::Agent {
            features.push(Feature::Grants);
        }
        features.push(Feature::Settings);
        if role == Role::X {
            features.push(Feature::Security);
        }
        Ok(Viewer {
            device_id,
            role,
            name,
            via,
            can_sign,
            features,
        })
    }
}

async fn read<T: Send + 'static>(
    app: App,
    reader: Reader,
    f: impl FnOnce(&Ctx, Viewer) -> Result<T> + Send + 'static,
) -> Api<Json<T>> {
    Ok(Json(app.tx(move |ctx| f(ctx, reader.viewer(ctx)?)).await?))
}
async fn info(State(app): State<App>, h: HeaderMap) -> Api<Json<SessionInfo>> {
    let hash = cookie(&h)?;
    Ok(Json(app.tx(move |ctx| session(ctx, &hash)).await?))
}
async fn me(State(app): State<App>, reader: Reader) -> Api<Json<Viewer>> {
    read(app, reader, |_, viewer| Ok(viewer)).await
}
pub fn overview(ctx: &Ctx, viewer: &Viewer) -> Result<Summary> {
    let devices = Device::all(ctx.db)?;
    let active = devices
        .iter()
        .filter(|d| !d.revoked && d.badge.holder == hive_proto::badge::HolderKind::Agent);
    let online = active
        .clone()
        .filter(|d| d.seen.is_some_and(|t| now() - t <= 180))
        .count();
    let pending = inbox::items(ctx.db, &viewer.device_id, viewer.role)?
        .iter()
        .filter(|i| i.state == InboxState::Pending && i.request.expires_at >= now())
        .count();
    Ok(Summary {
        online: online as u32,
        total: active.count() as u32,
        fallback: fallback::load(ctx.db)?.state,
        road: crate::rekey::overview(ctx.db, &devices)?,
        pending_inbox: pending as u32,
        alerts: db::query(
            ctx.db,
            "SELECT doc FROM notifications ORDER BY id DESC LIMIT 500",
            [],
        )?,
        server_time: now(),
    })
}
async fn summary(State(app): State<App>, reader: Reader) -> Api<Json<Summary>> {
    read(app, reader, |ctx, v| overview(ctx, &v)).await
}
async fn network(State(app): State<App>, reader: Reader) -> Api<Json<NetworkView>> {
    read(app, reader, |ctx, _| crate::network::view(ctx)).await
}
async fn phones(State(app): State<App>, reader: Reader) -> Api<Json<PhoneList>> {
    read(app, reader, |ctx, v| {
        ensure!(
            matches!(v.role, Role::A | Role::X),
            Fault(ErrorCode::Forbidden)
        );
        crate::phone::view(ctx)
    })
    .await
}
async fn devices(State(app): State<App>, reader: Reader) -> Api<Json<Vec<DeviceView>>> {
    read(app, reader, |ctx, v| {
        Device::all(ctx.db)?
            .iter()
            .map(|d| lights::for_viewer(ctx.db, d, &v))
            .collect()
    })
    .await
}
async fn detail(
    State(app): State<App>,
    reader: Reader,
    Path(id): Path<DeviceId>,
) -> Api<Json<DeviceDetail>> {
    read(app, reader, move |ctx, v| {
        let d = Device::find(ctx.db, &id)?.context(Fault(ErrorCode::NotFound))?;
        Ok(DeviceDetail {
            device: lights::for_viewer(ctx.db, &d, &v)?,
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
    reader: Reader,
    Path(id): Path<DeviceId>,
    Query(q): Query<Range>,
) -> Api<Json<Vec<MetricsPoint>>> {
    read(app, reader, move |ctx, _| {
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
async fn requests(State(app): State<App>, reader: Reader) -> Api<Json<Vec<InboxItem>>> {
    read(app, reader, |ctx, v| {
        inbox::items(ctx.db, &v.device_id, v.role)
    })
    .await
}
async fn held(State(app): State<App>, reader: Reader) -> Api<Json<Vec<HeldItem>>> {
    read(app, reader, |ctx, v| {
        ensure!(v.role == Role::X, Fault(ErrorCode::Forbidden));
        holds::pending(ctx.db)
    })
    .await
}
async fn activity(
    State(app): State<App>,
    reader: Reader,
    Query(q): Query<audit::Filter>,
) -> Api<Json<ActivityPage>> {
    read(app, reader, move |ctx, _| audit::page(ctx.db, q)).await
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
