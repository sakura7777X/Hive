//! Local API on 127.0.0.1 for the desktop app (`/ui/v1`, same shapes as the desk's web
//! API) and the `hive` CLI (`/cli/v1`). Every request needs the bearer token from the
//! token file — "only listening on 127.0.0.1" is not enough on no-TUN machines (D-19).

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{FromRequest, Path, Query, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use hive_proto::device::DeviceView;
use hive_proto::envelope::{Action, ErrorBody, ErrorCode, MetaSetParams};
use hive_proto::exec::ExecParams;
use hive_proto::files::Folder;
use hive_proto::grant::{ApprovalDecision, GrantsCreateParams, RequestKind};
use hive_proto::ids::{DeviceId, Nonce, Recipient, Role};
use hive_proto::policy::Capability;
use hive_proto::ui::{Feature, LocalEnrollBody, LocalSettings, LocalStatus, Viewer, ViewerVia};
use serde::Deserialize;
use subtle::ConstantTimeEq;

use crate::agent::{AGENT_VERSION, Agent};

type AppState = Arc<Agent>;

/// Errors are `ErrorBody` (`{"code", "message"}`, codes from `ErrorCode`) with the matching
/// status, the same as everywhere else (review F-27).
struct ApiError(StatusCode, String);

impl ApiError {
    fn code(&self) -> ErrorCode {
        match self.0 {
            StatusCode::NOT_FOUND => ErrorCode::NotFound,
            StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => ErrorCode::Forbidden,
            StatusCode::CONFLICT => ErrorCode::Conflict,
            StatusCode::PAYLOAD_TOO_LARGE => ErrorCode::TooLarge,
            StatusCode::UNPROCESSABLE_ENTITY | StatusCode::BAD_REQUEST => ErrorCode::Invalid,
            StatusCode::TOO_MANY_REQUESTS => ErrorCode::RateLimited,
            StatusCode::GATEWAY_TIMEOUT => ErrorCode::Timeout,
            StatusCode::SERVICE_UNAVAILABLE | StatusCode::BAD_GATEWAY => ErrorCode::Unavailable,
            _ => ErrorCode::Internal,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = ErrorBody {
            code: self.code(),
            message: self.1,
        };
        (self.0, Json(body)).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        // A typed failure (ours or the remote device's) keeps its code; anything else is
        // most likely "could not reach it".
        match e.downcast_ref::<ErrorBody>() {
            Some(b) => ApiError(crate::dispatch::http_status(b.code), b.message.clone()),
            None => ApiError(StatusCode::BAD_GATEWAY, e.to_string()),
        }
    }
}

type ApiResult<T> = Result<T, ApiError>;

fn bad_request(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::UNPROCESSABLE_ENTITY, msg.into())
}

pub fn router(agent: Arc<Agent>) -> Router {
    let ui = Router::new()
        .route("/me", get(me))
        .route("/summary", get(desk_proxy))
        .route("/network", get(desk_proxy))
        .route("/devices", get(devices))
        .route("/devices/{id}", get(desk_proxy))
        .route("/devices/{id}/metrics", get(desk_proxy))
        .route("/activity", get(activity))
        .route("/inbox", get(inbox))
        .route("/inbox/{id}/decide", post(decide))
        .route("/holds", get(desk_proxy))
        .route("/holds/{id}", post(hold_release))
        .route("/events", get(events))
        .route("/devices/{id}/meta", post(meta))
        .route("/devices/{id}/ps", post(ps))
        .route("/devices/{id}/files", get(files_list))
        .route(
            "/devices/{id}/files/content",
            get(file_get).put(file_put).delete(file_delete),
        )
        .route("/grants", get(grants_list).post(grants_create))
        .route("/grants/{id}", delete(grants_revoke))
        .route("/requests", post(request_submit))
        .route("/local", get(local_status))
        .route("/local/enroll", post(local_enroll))
        .route("/local/settings", get(settings_get).put(settings_put))
        .route("/local/update/apply", post(update_apply))
        .route("/local/road/{what}", post(road_switch))
        .route("/road/rekey", post(road_rekey))
        .route("/road/fallback", post(road_fallback))
        .route("/road/relays", post(road_relays))
        .route("/phones", get(desk_proxy).post(phone_add))
        .route("/phones/{id}", delete(phone_remove))
        .route("/phones/{id}/renew", post(phone_renew));
    let cli = Router::new()
        .route("/directory", get(directory))
        .route("/status/{id}", get(remote_status))
        .route("/exec", post(exec))
        .route("/audit", get(audit))
        .route("/appoint-request", post(appoint_request))
        .route("/desk", post(desk_letter))
        .route("/broadcast", post(broadcast));
    #[cfg(feature = "manage")]
    let cli = cli
        .route("/invite", post(invite))
        .route("/web-invite", post(web_invite))
        .route("/rollout", post(rollout))
        .route("/revoke", post(revoke))
        .route("/c", get(lines_list))
        .route("/c/add", post(lines_add))
        .route("/c/remove", post(lines_remove));
    Router::new()
        .nest("/ui/v1", ui)
        .nest("/cli/v1", cli)
        .layer(middleware::from_fn_with_state(agent.clone(), auth))
        .layer(middleware::from_fn(cors))
        .layer(axum::extract::DefaultBodyLimit::max(2 * 1024 * 1024 * 1024))
        .with_state(agent)
}

/// Bearer token check (constant time). EventSource cannot send headers, so `/events`
/// also accepts `?token=`.
async fn auth(State(agent): State<AppState>, req: Request, next: Next) -> Response {
    if req.method() == Method::OPTIONS {
        return next.run(req).await;
    }
    let from_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_string);
    let from_query = req
        .uri()
        .query()
        .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("token=")))
        .map(str::to_string);
    let given = from_header.or(from_query).unwrap_or_default();
    if given.len() == agent.local_token.len()
        && bool::from(given.as_bytes().ct_eq(agent.local_token.as_bytes()))
    {
        next.run(req).await
    } else {
        ApiError(
            StatusCode::UNAUTHORIZED,
            "missing or wrong local token".into(),
        )
        .into_response()
    }
}

/// The desktop shell (Tauri) and its dev server may call us; nothing else needs CORS.
async fn cors(req: Request, next: Next) -> Response {
    let origin = req.headers().get(header::ORIGIN).cloned();
    let allowed = origin
        .as_ref()
        .and_then(|o| o.to_str().ok())
        .is_some_and(|o| {
            matches!(
                o,
                "tauri://localhost"
                    | "http://tauri.localhost"
                    | "https://tauri.localhost"
                    | "http://localhost:1420"
            )
        });
    let mut resp = if req.method() == Method::OPTIONS {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };
    if allowed {
        let h = resp.headers_mut();
        if let Some(o) = origin {
            h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, o);
        }
        h.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("authorization, content-type, x-hive-sha256"),
        );
        h.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, PUT, DELETE, OPTIONS"),
        );
    }
    resp
}

fn resolve_id(agent: &Agent, id: &str) -> ApiResult<DeviceId> {
    if id == "me" {
        return agent
            .identity()
            .map(|i| i.device_id)
            .ok_or_else(|| ApiError(StatusCode::CONFLICT, "not set up".into()));
    }
    DeviceId::parse(id).map_err(|e| bad_request(e.to_string()))
}

fn features_for(role: Option<Role>) -> Vec<Feature> {
    use Feature::*;
    match role {
        Some(Role::C) => vec![Connection, Files, Requests, Settings],
        Some(Role::X) => vec![
            Dashboard, Map, Files, Inbox, Activity, Grants, Settings, Security,
        ],
        Some(_) => vec![Dashboard, Map, Files, Inbox, Activity, Settings],
        None => vec![Settings],
    }
}

async fn me(State(agent): State<AppState>) -> ApiResult<Json<Viewer>> {
    let id = agent
        .identity()
        .ok_or_else(|| ApiError(StatusCode::CONFLICT, "not set up".into()))?;
    Ok(Json(Viewer {
        device_id: id.device_id.clone(),
        role: id.role().unwrap_or(Role::X),
        name: id.name.clone(),
        via: ViewerVia::Agent,
        can_sign: id.is_ready(),
        features: features_for(id.role()),
    }))
}

/// Read-only dashboard data comes from the desk, through our own authenticated line.
/// (`nest` strips `/ui/v1` from the request path; the desk wants the full path.)
async fn desk_proxy(State(agent): State<AppState>, req: Request) -> ApiResult<Response> {
    let rest = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_default();
    let path = if rest.starts_with("/ui/v1/") {
        rest
    } else {
        format!("/ui/v1{rest}")
    };
    let (status, body) = agent
        .desk
        .ui_query(&path)
        .await
        .map_err(|e| ApiError(StatusCode::SERVICE_UNAVAILABLE, e.to_string()))?;
    Ok((
        StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY),
        Json(body),
    )
        .into_response())
}

/// Devices: from the desk when connected, else from our cached roster — in the same shape
/// (`DeviceView[]`), with a gray light and "unknown" (review F-25).
async fn devices(State(agent): State<AppState>, req: Request) -> ApiResult<Response> {
    if agent.desk.is_connected() {
        return desk_proxy(State(agent), req).await;
    }
    let me = agent.identity();
    let viewer = me
        .as_ref()
        .and_then(|i| Some((i.device_id.clone(), i.role()?)));
    let views: Vec<DeviceView> = agent
        .directory
        .all()
        .iter()
        .map(|p| cached_view(viewer.as_ref(), p))
        .collect();
    Ok(Json(views).into_response())
}

/// A roster entry as a device card while the desk cannot be asked: what is known (name,
/// address, role-derived icon) plus what this device may do there without grants.
fn cached_view(viewer: Option<&(DeviceId, Role)>, p: &hive_proto::ws::PeerEntry) -> DeviceView {
    use hive_proto::device::{DeviceKind, DeviceMeta, DeviceStatus, Light};
    use hive_proto::ids::Platform;
    use hive_proto::policy::{Decision, PolicyInput, decide};
    let capabilities = match viewer {
        Some((id, role)) if !p.revoked => Capability::ALL
            .into_iter()
            .filter(|&cap| {
                decide(&PolicyInput {
                    caller_role: *role,
                    caller_id: id,
                    caller_manager: None,
                    target_role: p.role,
                    target_id: &p.device_id,
                    target_manager: p.manager.as_ref(),
                    cap,
                    settings: Default::default(),
                }) == Decision::Allow
            })
            .collect(),
        _ => vec![],
    };
    DeviceView {
        device_id: p.device_id.clone(),
        role: p.role,
        kind: match p.role {
            Role::S => DeviceKind::Server,
            Role::D => DeviceKind::Storage,
            _ => DeviceKind::Computer,
        },
        meta: DeviceMeta {
            name: p.name.clone(),
            ..Default::default()
        },
        status: if p.revoked {
            DeviceStatus::Revoked
        } else {
            DeviceStatus::Active
        },
        light: Light::Gray,
        light_reason: Some("前台暂时连不上，状态未知".into()),
        platform: Platform::Other,
        hostname: None,
        agent_version: None,
        update_available: None,
        last_seen: None,
        online_since: None,
        metrics: None,
        busy: None,
        path: None,
        ipv4: p.ipv4.clone(),
        manager: p.manager.clone(),
        badge_valid_until: None,
        viewer_capabilities: capabilities,
        road_join: None,
        open_ports: Default::default(),
        pubkey: Some(p.pubkey.clone()),
        desk_only: false,
        prefer_desk: false,
    }
}

#[derive(Deserialize)]
struct LimitQ {
    limit: Option<u32>,
    before: Option<u64>,
}

async fn activity(
    State(agent): State<AppState>,
    Query(q): Query<LimitQ>,
    req: Request,
) -> ApiResult<Response> {
    if agent.desk.is_connected() {
        return desk_proxy(State(agent), req).await;
    }
    let events = agent
        .audit
        .recent(q.limit.unwrap_or(100).min(500), q.before);
    let next = events.last().map(|e| e.seq);
    Ok(Json(hive_proto::ui::ActivityPage {
        events,
        next_before: next,
    })
    .into_response())
}

async fn audit(State(agent): State<AppState>, Query(q): Query<LimitQ>) -> Json<serde_json::Value> {
    let events = agent
        .audit
        .recent(q.limit.unwrap_or(50).min(1000), q.before);
    Json(serde_json::json!({ "events": events, "chain_ok": agent.audit.verify().is_ok() }))
}

async fn inbox(State(agent): State<AppState>, req: Request) -> ApiResult<Response> {
    let role = agent.identity().and_then(|i| i.role());
    if role == Some(Role::X) && agent.desk.is_connected() {
        return desk_proxy(State(agent), req).await;
    }
    Ok(Json(crate::requests::inbox(&agent)).into_response())
}

#[derive(Deserialize)]
struct DecideBody {
    approve: bool,
    #[serde(default)]
    scopes: Vec<Capability>,
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default)]
    note: String,
    /// Required when deciding for another device (owner's approval, D-05).
    #[serde(default)]
    target: Option<DeviceId>,
    #[serde(default)]
    requester: Option<DeviceId>,
}

async fn decide(
    State(agent): State<AppState>,
    Path(id): Path<String>,
    Json(b): Json<DecideBody>,
) -> ApiResult<Json<serde_json::Value>> {
    let request_id = Nonce::parse(&id).map_err(|e| bad_request(e.to_string()))?;
    let decision = if b.approve {
        ApprovalDecision::Approve {
            scopes: b.scopes.clone(),
            ttl_secs: b.ttl_secs.unwrap_or(3600),
        }
    } else {
        ApprovalDecision::Deny {
            note: b.note.clone(),
        }
    };
    let (me_id, _) = agent.me()?;
    match &b.target {
        Some(t) if t != &me_id.device_id => {
            // The owner approving a request addressed to another device.
            let requester = b
                .requester
                .clone()
                .ok_or_else(|| bad_request("requester is required"))?;
            let approval = hive_proto::grant::Approval {
                v: hive_proto::PROTO_VERSION,
                id: hive_crypto::new_nonce(),
                request_id,
                target: t.clone(),
                requester,
                approver: me_id.device_id.clone(),
                decision,
                issued_at: crate::now(),
                expires_at: crate::now() + hive_proto::limits::APPROVAL_TTL_SECS,
            };
            let signed = me_id.key.sign(&approval);
            let v = crate::ops::simple(
                &agent,
                t,
                Action::RequestDecide,
                serde_json::to_value(&signed).map_err(|e| bad_request(e.to_string()))?,
                None,
            )
            .await?;
            Ok(Json(v))
        }
        _ => Ok(Json(
            crate::requests::decide_local(&agent, &request_id, decision).await?,
        )),
    }
}

/// Ends the desk subscription when the last dashboard stream closes.
struct UiSubscription(Arc<Agent>);

impl UiSubscription {
    fn new(agent: Arc<Agent>) -> Self {
        if agent.ui_subscribers.fetch_add(1, Ordering::Relaxed) == 0 {
            agent
                .desk
                .send(hive_proto::ws::DeviceFrame::UiSubscribe { on: true });
        }
        Self(agent)
    }
}

impl Drop for UiSubscription {
    fn drop(&mut self) {
        if self.0.ui_subscribers.fetch_sub(1, Ordering::Relaxed) == 1 {
            self.0
                .desk
                .send(hive_proto::ws::DeviceFrame::UiSubscribe { on: false });
        }
    }
}

async fn events(
    State(agent): State<AppState>,
) -> Sse<impl futures::Stream<Item = Result<Event, Infallible>>> {
    let rx = agent.ui_events.subscribe();
    let guard = UiSubscription::new(agent.clone());
    let stream = futures::stream::unfold((rx, guard), |(mut rx, guard)| async move {
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    let data = serde_json::to_string(&ev).unwrap_or_default();
                    return Some((Ok(Event::default().data(data)), (rx, guard)));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => return None,
            }
        }
    });
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

async fn meta(
    State(agent): State<AppState>,
    Path(id): Path<String>,
    Json(mut p): Json<MetaSetParams>,
) -> ApiResult<Json<serde_json::Value>> {
    p.device = resolve_id(&agent, &id)?;
    Ok(Json(crate::ops::meta(&agent, p).await?))
}

#[derive(Deserialize)]
struct PsBody {
    limit: Option<u32>,
}

async fn ps(
    State(agent): State<AppState>,
    Path(id): Path<String>,
    body: Option<Json<PsBody>>,
) -> ApiResult<Response> {
    let to = resolve_id(&agent, &id)?;
    let limit = body.and_then(|b| b.limit);
    if Some(&to) == agent.identity().map(|i| i.device_id).as_ref() {
        let list = crate::ops::own_processes(limit)
            .await
            .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        return Ok(Json(list).into_response());
    }
    Ok(Json(crate::ops::ps(&agent, &to, limit).await?).into_response())
}

#[derive(Deserialize)]
struct FileQ {
    folder: String,
    #[serde(default)]
    c: Option<String>,
    #[serde(default)]
    path: String,
}

fn folder_of(q: &FileQ) -> ApiResult<Folder> {
    Ok(match q.folder.as_str() {
        "public" => Folder::Public,
        "depot" => Folder::Depot,
        "inbox" => Folder::Inbox,
        "path" => Folder::Path,
        "client" => Folder::Client {
            c: DeviceId::parse(q.c.as_deref().unwrap_or_default())
                .map_err(|e| bad_request(e.to_string()))?,
        },
        other => return Err(bad_request(format!("unknown folder {other}"))),
    })
}

async fn files_list(
    State(agent): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<FileQ>,
) -> ApiResult<Response> {
    let to = resolve_id(&agent, &id)?;
    Ok(Json(crate::ops::list(&agent, &to, folder_of(&q)?, q.path.clone()).await?).into_response())
}

async fn file_get(
    State(agent): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<FileQ>,
) -> ApiResult<Response> {
    let to = resolve_id(&agent, &id)?;
    let busy = agent.busy.transfer().await;
    let data = crate::ops::get_during(&agent, &to, folder_of(&q)?, q.path.clone(), &busy).await?;
    let name = q.path.rsplit('/').next().unwrap_or("file");
    Response::builder()
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_DISPOSITION, attachment(name))
        .body(busy.until_sent(Body::from(data)))
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

/// `Content-Disposition` for a download. Header values must be visible ASCII, so a name like
/// `报告.txt` goes in `filename*` (RFC 6266 / 5987, UTF-8, percent-encoded) with an ASCII
/// stand-in in `filename` for old clients. (A raw non-ASCII name made every download of such
/// a file fail with 500 after the whole transfer; found on the real network.)
fn attachment(name: &str) -> HeaderValue {
    let plain: String = name
        .chars()
        .map(|c| match c {
            ' ' | '!' | '#'..='[' | ']'..='~' => c,
            _ => '_',
        })
        .collect();
    let mut encoded = String::new();
    for b in name.bytes() {
        match b {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'!'
            | b'#'
            | b'$'
            | b'&'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~' => encoded.push(b as char),
            _ => encoded.push_str(&format!("%{b:02X}")),
        }
    }
    HeaderValue::from_str(&format!(
        "attachment; filename=\"{plain}\"; filename*=UTF-8''{encoded}"
    ))
    .unwrap_or(HeaderValue::from_static("attachment"))
}

async fn file_put(
    State(agent): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<FileQ>,
    req: Request,
) -> ApiResult<Response> {
    let to = resolve_id(&agent, &id)?;
    let busy = agent.busy.transfer().await;
    let body = Bytes::from_request(req, &agent)
        .await
        .map_err(|e| ApiError(e.status(), "upload failed".into()))?;
    Ok(Json(
        crate::ops::put_during(
            &agent,
            &to,
            folder_of(&q)?,
            q.path.clone(),
            body.to_vec(),
            &busy,
        )
        .await?,
    )
    .into_response())
}

async fn file_delete(
    State(agent): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<FileQ>,
) -> ApiResult<StatusCode> {
    let to = resolve_id(&agent, &id)?;
    crate::ops::delete(&agent, &to, folder_of(&q)?, q.path.clone()).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn grants_list(State(agent): State<AppState>) -> ApiResult<Json<hive_proto::ui::GrantList>> {
    let (id, _) = agent.me()?;
    Ok(Json(hive_proto::ui::GrantList {
        device: id.device_id,
        grants: agent.grants.list(200),
    }))
}

async fn grants_create(
    State(agent): State<AppState>,
    Json(p): Json<GrantsCreateParams>,
) -> ApiResult<Json<serde_json::Value>> {
    Ok(Json(crate::requests::create_grant(&agent, p).await?))
}

async fn grants_revoke(
    State(agent): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let gid = if id == "all" {
        None
    } else {
        Some(Nonce::parse(&id).map_err(|e| bad_request(e.to_string()))?)
    };
    let n = crate::requests::revoke_grants(&agent, gid.as_ref(), None)?;
    Ok(Json(serde_json::json!({ "revoked": n })))
}

#[derive(Deserialize)]
struct RequestBody {
    to: DeviceId,
    kind: RequestKind,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    ttl_secs: Option<i64>,
}

async fn request_submit(
    State(agent): State<AppState>,
    Json(b): Json<RequestBody>,
) -> ApiResult<Json<serde_json::Value>> {
    let req = crate::requests::submit_request(
        &agent,
        &b.to,
        b.kind,
        b.reason,
        b.ttl_secs
            .unwrap_or(hive_proto::limits::REQUEST_DEFAULT_TTL_SECS),
    )
    .await?;
    Ok(Json(serde_json::to_value(req).unwrap_or_default()))
}

async fn local_status(State(agent): State<AppState>) -> Json<LocalStatus> {
    let id = agent.identity();
    let pending_since = id.as_ref().and_then(|i| match &i.pending {
        Some(crate::identity::Pending::Main { since, .. })
        | Some(crate::identity::Pending::Line { since, .. })
        | Some(crate::identity::Pending::Appoint { since }) => Some(*since),
        None => None,
    });
    let update = crate::update::available(&agent).map(|m| hive_proto::ui::LocalUpdate {
        version: m.version,
        notes: m.notes,
        downloaded: false,
    });
    let manager_name = id.as_ref().and_then(|i| i.manager_link.as_ref()).map(|l| {
        agent
            .store
            .kv_get("manager_name")
            .ok()
            .flatten()
            .unwrap_or_else(|| l.b.to_string())
    });
    Json(LocalStatus {
        enrolled: id.as_ref().is_some_and(|i| i.is_ready()),
        device_id: id.as_ref().map(|i| i.device_id.clone()),
        server: id.as_ref().and_then(|i| i.server.clone()),
        desk_connected: agent.desk.is_connected(),
        road: Some(agent.recent_road_status().await),
        manager_name,
        agent_version: AGENT_VERSION.into(),
        pending_since,
        update,
        enroll_failed: id.as_ref().and_then(|i| i.enroll_failed.clone()),
    })
}

async fn local_enroll(
    State(agent): State<AppState>,
    Json(b): Json<LocalEnrollBody>,
) -> ApiResult<Json<LocalStatus>> {
    // Runs to the end even if the caller goes away, and whatever request is then waiting
    // keeps being asked about in the background, however this attempt ended.
    let a = agent.clone();
    let outcome = tokio::spawn(async move {
        let outcome = crate::enroll::enroll(&a, &b.code).await;
        tokio::spawn(crate::enroll::resume(a));
        outcome
    })
    .await
    .map_err(|_| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "enrollment stopped".into(),
        )
    })?;
    outcome?;
    Ok(local_status(State(agent)).await)
}

async fn settings_get(State(agent): State<AppState>) -> Json<LocalSettings> {
    Json(agent.settings())
}

async fn settings_put(
    State(agent): State<AppState>,
    Json(s): Json<LocalSettings>,
) -> ApiResult<Json<LocalSettings>> {
    // Finish applying persisted changes even if the local caller disconnects.
    let saved = tokio::spawn(async move { agent.set_settings(s).await })
        .await
        .map_err(|_| {
            ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "settings update failed".into(),
            )
        })??;
    Ok(Json(saved))
}

async fn update_apply(State(agent): State<AppState>) -> ApiResult<StatusCode> {
    let a = agent.clone();
    tokio::spawn(async move {
        if let Err(e) = crate::update::install_offered(&a).await {
            a.notify(
                hive_proto::ws::NotifyLevel::Warning,
                "update_failed",
                "更新失败",
                e.to_string(),
            );
        }
    });
    Ok(StatusCode::ACCEPTED)
}

async fn road_switch(
    State(agent): State<AppState>,
    Path(what): Path<String>,
) -> ApiResult<StatusCode> {
    match what.as_str() {
        "stop" => agent.road.stop().await,
        "start" => {
            let me = agent.identity().map(|i| i.device_id.to_string());
            agent.road.start(me.as_deref().unwrap_or_default()).await
        }
        _ => return Err(bad_request("stop or start")),
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn directory(State(agent): State<AppState>) -> Json<Vec<hive_proto::ws::PeerEntry>> {
    Json(agent.directory.all())
}

async fn remote_status(
    State(agent): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let to = resolve_id(&agent, &id)?;
    Ok(Json(crate::ops::status(&agent, &to).await?))
}

#[derive(Deserialize)]
struct ExecBody {
    target: String,
    params: ExecParams,
}

/// Streams NDJSON `ExecEvent`s.
async fn exec(State(agent): State<AppState>, Json(b): Json<ExecBody>) -> ApiResult<Response> {
    let to = resolve_id(&agent, &b.target)?;
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let tx2 = tx.clone();
        let res = crate::ops::exec(&agent, &to, b.params, move |ev| {
            let _ = tx2.send(serde_json::to_string(&ev).unwrap_or_default());
        })
        .await;
        if let Err(e) = res {
            // The typed code (if any) lets the CLI say why without echoing the message.
            let code = e.downcast_ref::<ErrorBody>().map(|b| b.code);
            let _ = tx.send(
                serde_json::json!({ "t": "error", "code": code, "message": e.to_string() })
                    .to_string(),
            );
        }
    });
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        rx.recv()
            .await
            .map(|l| (Ok::<_, Infallible>(Bytes::from(format!("{l}\n"))), rx))
    });
    Response::builder()
        .header(header::CONTENT_TYPE, "application/x-ndjson")
        .body(Body::from_stream(stream))
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

#[derive(Deserialize)]
struct NameBody {
    name: String,
}

async fn appoint_request(
    State(agent): State<AppState>,
    Json(b): Json<NameBody>,
) -> ApiResult<Json<serde_json::Value>> {
    Ok(Json(
        serde_json::json!({ "code": crate::enroll::appoint_request(&agent, &b.name)? }),
    ))
}

#[derive(Deserialize)]
struct DeskBody {
    action: Action,
    params: serde_json::Value,
}

/// Generic letter to the desk (relay.fallback, web.unban, rollout.start, held.release).
async fn desk_letter(
    State(agent): State<AppState>,
    Json(b): Json<DeskBody>,
) -> ApiResult<Json<serde_json::Value>> {
    if !b.action.is_server_action()
        || matches!(b.action, Action::InviteRegister | Action::WebInvite)
    {
        return Err(bad_request("not a desk action"));
    }
    let d = crate::outgoing::to_desk(&agent, b.action, &b.params).await?;
    Ok(Json(serde_json::to_value(d).unwrap_or_default()))
}

#[derive(Deserialize)]
struct HoldReleaseBody {
    release: bool,
}

/// `held.release` from the desktop app or CLI: this device (role X) signs it to the desk.
/// Returns the desk's result; a refusal becomes a 409 with the desk's message.
async fn hold_release(
    State(agent): State<AppState>,
    Path(held_id): Path<u64>,
    Json(b): Json<HoldReleaseBody>,
) -> ApiResult<Json<serde_json::Value>> {
    let p = hive_proto::envelope::HeldReleaseParams {
        held_id,
        release: b.release,
    };
    let d = crate::outgoing::to_desk(&agent, Action::HeldRelease, &p).await?;
    if !d.ok {
        let msg = d.error.map_or_else(|| "refused".to_string(), |e| e.message);
        return Err(ApiError(StatusCode::CONFLICT, msg));
    }
    Ok(Json(d.result))
}

/// `road.rekey` from the desktop app (D-24): this device signs it, the desk decides (A or X
/// only). Returns the desk's result (`null`, or `{ "held_id": n }` when the owner's hourly
/// limit held it); a refusal (e.g. agents too old for a shared secret) becomes a 409.
async fn road_rekey(
    State(agent): State<AppState>,
    Json(p): Json<hive_proto::envelope::RoadRekeyParams>,
) -> ApiResult<Json<serde_json::Value>> {
    owner_letter(&agent, Action::RoadRekey, &p).await
}

/// The standby relay: automatic, always on or always off (A or X). "Automatic" while it is
/// on means: try now whether the network holds without it.
async fn road_fallback(
    State(agent): State<AppState>,
    Json(p): Json<hive_proto::envelope::RelayFallbackParams>,
) -> ApiResult<Json<serde_json::Value>> {
    owner_letter(&agent, Action::RelayFallback, &p).await
}

/// Replace the list of public relays (A or X).
async fn road_relays(
    State(agent): State<AppState>,
    Json(p): Json<hive_proto::envelope::RelayNodesParams>,
) -> ApiResult<Json<serde_json::Value>> {
    owner_letter(&agent, Action::RelayNodes, &p).await
}

/// Add a phone to the road (A or X). The reply carries its pass card (a key): never logged,
/// never audited, and marked `Cache-Control: no-store`.
async fn phone_add(
    State(agent): State<AppState>,
    Json(p): Json<hive_proto::envelope::PhoneAddParams>,
) -> ApiResult<Response> {
    let body = owner_letter(&agent, Action::PhoneAdd, &p).await?;
    Ok((
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        body,
    )
        .into_response())
}

/// Issue a new pass card for an existing phone (A or X), voiding the old one.
async fn phone_renew(
    State(agent): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let phone = DeviceId::parse(&id).map_err(|e| bad_request(e.to_string()))?;
    let body = owner_letter(
        &agent,
        Action::PhoneRenew,
        &hive_proto::envelope::PhoneParams { phone },
    )
    .await?;
    Ok((
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        body,
    )
        .into_response())
}

/// Remove a phone from the road (A or X).
async fn phone_remove(
    State(agent): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let phone = DeviceId::parse(&id).map_err(|e| bad_request(e.to_string()))?;
    let body = owner_letter(
        &agent,
        Action::PhoneRemove,
        &hive_proto::envelope::PhoneParams { phone },
    )
    .await?;
    Ok((
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        body,
    )
        .into_response())
}

/// Sign a letter to the desk and pass its answer on; a refusal becomes a 409.
async fn owner_letter<P: serde::Serialize>(
    agent: &Agent,
    action: Action,
    params: &P,
) -> ApiResult<Json<serde_json::Value>> {
    let d = crate::outgoing::to_desk(agent, action, params).await?;
    if !d.ok {
        let msg = d.error.map_or_else(|| "refused".to_string(), |e| e.message);
        return Err(ApiError(StatusCode::CONFLICT, msg));
    }
    Ok(Json(d.result))
}

#[derive(Deserialize)]
struct BroadcastBody {
    action: Action,
}

/// 一键断开 / 恢复 (A only; receivers enforce it anyway).
async fn broadcast(
    State(agent): State<AppState>,
    Json(b): Json<BroadcastBody>,
) -> ApiResult<Json<serde_json::Value>> {
    let role = agent.identity().and_then(|i| i.role());
    if role.is_none_or(|r| !b.action.broadcast_allowed(r)) {
        return Err(ApiError(StatusCode::FORBIDDEN, "not allowed".into()));
    }
    let letter = crate::outgoing::build(
        &agent,
        Recipient::Broadcast,
        b.action,
        &serde_json::json!({}),
        300,
        None,
        None,
    )?;
    let a = agent
        .desk
        .letter(letter, None, Duration::from_secs(30))
        .await?;
    // The desk may refuse the broadcast (e.g. a full queue): that is a failure, not "sent"
    // (review M-05).
    if let crate::desk::DeskAnswer::Desk(d) = &a
        && !d.ok
    {
        let refused = d.error.clone().unwrap_or_else(|| {
            crate::dispatch::err(ErrorCode::Conflict, "the front desk refused the broadcast")
        });
        return Err(anyhow::Error::from(refused).into());
    }
    Ok(Json(
        serde_json::json!({ "sent": true, "answer": format!("{a:?}").chars().take(200).collect::<String>() }),
    ))
}

#[cfg(feature = "manage")]
#[derive(Deserialize)]
struct InviteBody {
    role: Role,
    name: String,
    #[serde(default)]
    ttl_hours: Option<i64>,
}

#[cfg(feature = "manage")]
async fn invite(
    State(agent): State<AppState>,
    Json(b): Json<InviteBody>,
) -> ApiResult<Json<serde_json::Value>> {
    let code =
        crate::issuer::create_invite(&agent, b.role, &b.name, b.ttl_hours.unwrap_or(24) * 3600)
            .await?;
    Ok(Json(serde_json::json!({ "code": code })))
}

#[cfg(feature = "manage")]
async fn web_invite(
    State(agent): State<AppState>,
    Json(b): Json<NameBody>,
) -> ApiResult<Json<serde_json::Value>> {
    let w = crate::issuer::create_web_invite(&agent, &b.name, 24 * 3600).await?;
    Ok(Json(
        serde_json::json!({ "key": w.key, "entry_url": w.entry_url }),
    ))
}

#[cfg(feature = "manage")]
#[derive(Deserialize)]
struct RolloutBody {
    manifest: hive_proto::signed::Signed<hive_proto::release::ReleaseManifest>,
    #[serde(default)]
    canary: Vec<DeviceId>,
    #[serde(default)]
    wait_secs: Option<u64>,
    /// Supersede a rollout that is still in progress.
    #[serde(default)]
    replace: bool,
}

#[cfg(feature = "manage")]
async fn rollout(
    State(agent): State<AppState>,
    Json(b): Json<RolloutBody>,
) -> ApiResult<Json<crate::issuer::RolloutStarted>> {
    let started = crate::issuer::start_rollout(
        &agent,
        b.manifest,
        b.canary,
        b.wait_secs.unwrap_or(1800),
        b.replace,
    )
    .await?;
    Ok(Json(started))
}

#[cfg(feature = "manage")]
#[derive(Deserialize)]
struct RevokeBody {
    device: DeviceId,
    #[serde(default)]
    reason: String,
}

#[cfg(feature = "manage")]
async fn revoke(State(agent): State<AppState>, Json(b): Json<RevokeBody>) -> ApiResult<StatusCode> {
    crate::issuer::revoke(&agent, &b.device, &b.reason).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(feature = "manage")]
async fn lines_list(State(agent): State<AppState>) -> Json<serde_json::Value> {
    let lines: Vec<serde_json::Value> = crate::lines::list(&agent)
        .into_iter()
        .map(|l| serde_json::json!({ "c": l.c, "name": l.name, "state": l.state, "b_ip": l.b_ip, "c_ip": l.c_ip }))
        .collect();
    Json(serde_json::Value::Array(lines))
}

#[cfg(feature = "manage")]
async fn lines_add(
    State(agent): State<AppState>,
    Json(b): Json<NameBody>,
) -> ApiResult<Json<serde_json::Value>> {
    Ok(Json(
        serde_json::json!({ "code": crate::lines::add(&agent, &b.name).await? }),
    ))
}

#[cfg(feature = "manage")]
#[derive(Deserialize)]
struct CBody {
    c: DeviceId,
}

#[cfg(feature = "manage")]
async fn lines_remove(
    State(agent): State<AppState>,
    Json(b): Json<CBody>,
) -> ApiResult<StatusCode> {
    crate::lines::remove(&agent, &b.c).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Serve on 127.0.0.1:<local_port>.
pub async fn serve(agent: Arc<Agent>) -> anyhow::Result<()> {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], agent.cfg.local_port));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!("local API on http://{addr}");
    let app = router(agent.clone());
    agent.local_bound.store(true, Ordering::Release);
    let result = axum::serve(listener, app).await;
    agent.local_bound.store(false, Ordering::Release);
    result?;
    Ok(())
}

#[cfg(test)]
mod contract_tests {
    use super::*;
    use tower::ServiceExt;

    #[test]
    fn download_names_with_any_characters_make_a_valid_header() {
        let h = attachment("中文 报告\"v2\".txt");
        let v = h.to_str().unwrap();
        assert_eq!(
            v,
            "attachment; filename=\"__ ___v2_.txt\"; \
             filename*=UTF-8''%E4%B8%AD%E6%96%87%20%E6%8A%A5%E5%91%8A%22v2%22.txt"
        );
        assert_eq!(
            attachment("plain.txt").to_str().unwrap(),
            "attachment; filename=\"plain.txt\"; filename*=UTF-8''plain.txt"
        );
    }

    #[tokio::test]
    async fn holds_routes_need_the_local_token_and_the_desk() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let agent = Agent::open(crate::config::AgentConfig {
            state_dir: Some(dir.path().into()),
            ..Default::default()
        })
        .unwrap();
        let get_holds = |authorized: bool| {
            let mut req = Request::get("/ui/v1/holds");
            if authorized {
                req = req.header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", agent.local_token),
                );
            }
            router(agent.clone()).oneshot(req.body(Body::empty()).unwrap())
        };
        assert_eq!(
            get_holds(false).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        assert!(!get_holds(true).await.unwrap().status().is_success());

        let post_hold = |authorized: bool| {
            let mut req =
                Request::post("/ui/v1/holds/1").header(header::CONTENT_TYPE, "application/json");
            if authorized {
                req = req.header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", agent.local_token),
                );
            }
            router(agent.clone()).oneshot(req.body(Body::from(r#"{"release":true}"#)).unwrap())
        };
        assert_eq!(
            post_hold(false).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        assert!(!post_hold(true).await.unwrap().status().is_success());
    }

    #[tokio::test]
    async fn road_rekey_needs_the_local_token_and_the_desk() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let agent = Agent::open(crate::config::AgentConfig {
            state_dir: Some(dir.path().into()),
            ..Default::default()
        })
        .unwrap();
        let post = |authorized: bool| {
            let mut req =
                Request::post("/ui/v1/road/rekey").header(header::CONTENT_TYPE, "application/json");
            if authorized {
                req = req.header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", agent.local_token),
                );
            }
            router(agent.clone())
                .oneshot(req.body(Body::from(r#"{"admission":"shared"}"#)).unwrap())
        };
        assert_eq!(
            post(false).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        // Not enrolled, no desk: the letter cannot be signed or sent, and nothing pretends it was.
        assert!(!post(true).await.unwrap().status().is_success());
    }

    #[tokio::test]
    async fn phone_routes_need_the_local_token_and_the_desk() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let agent = Agent::open(crate::config::AgentConfig {
            state_dir: Some(dir.path().into()),
            ..Default::default()
        })
        .unwrap();
        let send = |method: Method, uri: &str, body: Option<&str>, authorized: bool| {
            let mut req = Request::builder().method(method).uri(uri);
            if body.is_some() {
                req = req.header(header::CONTENT_TYPE, "application/json");
            }
            if authorized {
                req = req.header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", agent.local_token),
                );
            }
            let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
            router(agent.clone()).oneshot(req.body(body).unwrap())
        };
        for (method, uri, body) in [
            (Method::GET, "/ui/v1/phones", None),
            (Method::POST, "/ui/v1/phones", Some(r#"{"name":"iPhone"}"#)),
            (Method::POST, "/ui/v1/phones/phone-1a2b/renew", None),
            (Method::DELETE, "/ui/v1/phones/phone-1a2b", None),
        ] {
            assert_eq!(
                send(method.clone(), uri, body, false)
                    .await
                    .unwrap()
                    .status(),
                StatusCode::UNAUTHORIZED,
                "{method} {uri}"
            );
            assert!(
                !send(method.clone(), uri, body, true)
                    .await
                    .unwrap()
                    .status()
                    .is_success(),
                "{method} {uri}"
            );
        }
        assert!(agent.audit.recent(10, None).is_empty());
    }

    #[tokio::test]
    async fn road_ports_require_a_local_token_and_reject_reserved_or_excess_ports() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let agent = Agent::open(crate::config::AgentConfig {
            state_dir: Some(dir.path().into()),
            local_port: 8500,
            rpc_port: 9000,
            ..Default::default()
        })
        .unwrap();
        let put = |s: &LocalSettings, authorized: bool| {
            let mut req = Request::put("/ui/v1/local/settings")
                .header(header::CONTENT_TYPE, "application/json");
            if authorized {
                req = req.header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", agent.local_token),
                );
            }
            router(agent.clone()).oneshot(
                req.body(Body::from(serde_json::to_vec(s).unwrap()))
                    .unwrap(),
            )
        };
        let mut s = agent.settings();
        s.road_open.tcp = vec![agent.cfg.peer_port];
        assert_eq!(
            put(&s, false).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        for port in [0, 8500, 9000, 9001, 9002] {
            s.road_open.udp = vec![port];
            assert_eq!(
                put(&s, true).await.unwrap().status(),
                StatusCode::UNPROCESSABLE_ENTITY
            );
        }
        s.road_open.udp = (1..=hive_proto::limits::ROAD_OPEN_PORTS_MAX as u16).collect();
        assert_eq!(
            put(&s, true).await.unwrap().status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert!(agent.settings().road_open.is_empty());
        assert!(agent.audit.recent(1, None).is_empty());
        s.road_open.udp.clear();
        assert_eq!(put(&s, true).await.unwrap().status(), StatusCode::OK);
        assert_eq!(agent.settings(), s);
    }

    #[test]
    fn cached_cards_have_the_dashboard_shape() {
        let p = hive_proto::ws::PeerEntry {
            device_id: DeviceId::parse("d1-0001").unwrap(),
            role: Role::D,
            manager: None,
            name: "仓库".into(),
            pubkey: hive_crypto::keys::DeviceKey::generate().public(),
            enc_pubkey: None,
            ipv4: Some("10.88.0.7".into()),
            peer_port: 7443,
            revoked: false,
        };
        let me = (DeviceId::parse("b2-7f3a").unwrap(), Role::B);
        let v = cached_view(Some(&me), &p);
        // Round-trips as the same type the desk sends.
        let json = serde_json::to_value(&v).unwrap();
        let back: DeviceView = serde_json::from_value(json).unwrap();
        assert_eq!(back.meta.name, "仓库");
        assert_eq!(back.light, hive_proto::device::Light::Gray);
        assert!(back.viewer_capabilities.contains(&Capability::View));
        assert!(cached_view(None, &p).viewer_capabilities.is_empty());
    }

    #[test]
    fn typed_failures_keep_their_code() {
        let e: ApiError =
            anyhow::Error::from(crate::dispatch::err(ErrorCode::NotFound, "gone")).into();
        assert_eq!(e.0, StatusCode::NOT_FOUND);
        let r = e.into_response();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        let e: ApiError = anyhow::anyhow!("connection refused").into();
        assert_eq!(e.code(), ErrorCode::Unavailable);
        assert_eq!(bad_request("x").code(), ErrorCode::Invalid);
    }

    #[cfg(feature = "manage")]
    #[tokio::test]
    async fn rollout_route_requires_token_and_rejects_bad_manifest_signature() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let mut agent = Agent::open(crate::config::AgentConfig {
            state_dir: Some(dir.path().into()),
            ..Default::default()
        })
        .unwrap();
        let update_key = hive_crypto::DeviceKey::generate();
        let wrong_key = hive_crypto::DeviceKey::generate();
        Arc::get_mut(&mut agent).unwrap().update_key = Some(update_key.public());
        let root = hive_crypto::RootKey::from_seed_for_tests(hive_crypto::random_bytes());
        let mut id =
            crate::identity::Identity::create(&agent.paths, "a01".parse().unwrap(), "A".into())
                .unwrap();
        id.root = Some(root.public());
        let chain = hive_crypto::issue::issue_badge(
            hive_crypto::issue::IssuerKey::Root(&root),
            hive_proto::badge::BadgeBody {
                v: 1,
                device_id: id.device_id.clone(),
                name: id.name.clone(),
                role: Role::A,
                manager: None,
                holder: hive_proto::badge::HolderKind::Agent,
                pubkey: id.key.public(),
                enc_pubkey: Some(id.enc.public()),
                issuer: hive_proto::badge::Issuer::Root,
                issued_at: crate::now(),
                valid_until: crate::now() + 86_400,
                serial: hive_crypto::new_serial(),
            },
        )
        .unwrap();
        id.install_chain(chain, &Default::default(), crate::now())
            .unwrap();
        agent.set_identity(id);

        let bad_manifest = wrong_key.sign(&hive_proto::release::ReleaseManifest {
            v: 1,
            version: "0.2.0".into(),
            published_at: crate::now(),
            easytier_version: "2.6.4".into(),
            notes: String::new(),
            artifacts: vec![],
            cli: vec![],
        });
        let body = serde_json::to_vec(&serde_json::json!({ "manifest": bad_manifest })).unwrap();
        let post = |authorized: bool| {
            let mut req =
                Request::post("/cli/v1/rollout").header(header::CONTENT_TYPE, "application/json");
            if authorized {
                req = req.header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", agent.local_token),
                );
            }
            router(agent.clone()).oneshot(req.body(Body::from(body.clone())).unwrap())
        };
        assert_eq!(
            post(false).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            post(true).await.unwrap().status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    #[tokio::test]
    async fn ps_route_for_me_and_own_id_uses_own_processes_and_enforces_cap() {
        use axum::body::to_bytes;
        use hive_proto::exec::ProcessInfo;

        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let agent = Agent::open(crate::config::AgentConfig {
            state_dir: Some(dir.path().into()),
            ..Default::default()
        })
        .unwrap();

        let post_ps = |target: &str, body: &str| {
            let req = Request::post(format!("/ui/v1/devices/{target}/ps"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", agent.local_token),
                )
                .body(Body::from(body.to_owned()))
                .unwrap();
            router(agent.clone()).oneshot(req)
        };

        // Before setup, `me` still returns 409 Conflict.
        assert_eq!(
            post_ps("me", r#"{"limit":600}"#).await.unwrap().status(),
            StatusCode::CONFLICT
        );

        // Even before a badge is installed, an existing local identity still answers
        // local `ps` requests via `ops::own_processes` (preserving unenrolled behavior).
        let mut id =
            crate::identity::Identity::create(&agent.paths, "b01".parse().unwrap(), "B".into())
                .unwrap();
        let own_id = id.device_id.to_string();
        agent.set_identity(id.clone());

        for target in ["me", own_id.as_str()] {
            let resp = post_ps(target, r#"{"limit":1000}"#).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap();
            let list: Vec<ProcessInfo> = serde_json::from_slice(&bytes).unwrap();
            assert!(!list.is_empty() && list.len() <= crate::ops::PS_LIMIT_MAX as usize);
        }

        // Install a badge (enrolled state) and verify both `me` and the real device id
        // stay capped at 500 when given a limit > 500, and honor smaller limits too.
        let root = hive_crypto::RootKey::from_seed_for_tests(hive_crypto::random_bytes());
        id.root = Some(root.public());
        let chain = hive_crypto::issue::issue_badge(
            hive_crypto::issue::IssuerKey::Root(&root),
            hive_proto::badge::BadgeBody {
                v: 1,
                device_id: id.device_id.clone(),
                name: id.name.clone(),
                role: Role::B,
                manager: None,
                holder: hive_proto::badge::HolderKind::Agent,
                pubkey: id.key.public(),
                enc_pubkey: Some(id.enc.public()),
                issuer: hive_proto::badge::Issuer::Root,
                issued_at: crate::now(),
                valid_until: crate::now() + 86_400,
                serial: hive_crypto::new_serial(),
            },
        )
        .unwrap();
        id.install_chain(chain, &Default::default(), crate::now())
            .unwrap();
        agent.set_identity(id);

        assert_eq!(crate::ops::clamp_ps_limit(Some(1000)), 500);
        assert_eq!(crate::ops::clamp_ps_limit(None), 50);

        for target in ["me", own_id.as_str()] {
            let resp = post_ps(target, r#"{"limit":1000}"#).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap();
            let list: Vec<ProcessInfo> = serde_json::from_slice(&bytes).unwrap();
            assert!(!list.is_empty() && list.len() <= 500);

            let small = post_ps(target, r#"{"limit":3}"#).await.unwrap();
            assert_eq!(small.status(), StatusCode::OK);
            let bytes = to_bytes(small.into_body(), 1024 * 1024).await.unwrap();
            let list: Vec<ProcessInfo> = serde_json::from_slice(&bytes).unwrap();
            assert!(!list.is_empty() && list.len() <= 3);
        }
    }
}
