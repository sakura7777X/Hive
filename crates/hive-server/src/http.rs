use crate::{enroll, state::App, static_web, ui_api, ws_device};
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode as Status},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use hive_proto::envelope::{ErrorBody, ErrorCode};
use std::{fmt, net::IpAddr};
use subtle::ConstantTimeEq;
use tower::ServiceExt;

pub type Api<T> = Result<T, Fault>;
#[derive(Debug, Copy, Clone)]
pub struct Fault(pub ErrorCode);
impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("request rejected")
    }
}
impl std::error::Error for Fault {}
impl From<anyhow::Error> for Fault {
    fn from(err: anyhow::Error) -> Self {
        if let Some(f) = err.downcast_ref::<Self>() {
            return *f;
        }
        if err.is::<rusqlite::Error>() {
            return Self(ErrorCode::Internal);
        }
        if err.is::<serde_json::Error>() {
            return Self(ErrorCode::Invalid);
        }
        Self(ErrorCode::Forbidden)
    }
}
impl Fault {
    pub fn body(self) -> ErrorBody {
        ErrorBody {
            code: self.0,
            message: "Request rejected".into(),
        }
    }
}
impl IntoResponse for Fault {
    fn into_response(self) -> Response {
        let status = match self.0 {
            ErrorCode::BadSignature => Status::UNAUTHORIZED,
            ErrorCode::NotFound => Status::NOT_FOUND,
            ErrorCode::Conflict | ErrorCode::Replay => Status::CONFLICT,
            ErrorCode::TooLarge => Status::PAYLOAD_TOO_LARGE,
            ErrorCode::Invalid => Status::UNPROCESSABLE_ENTITY,
            ErrorCode::RateLimited => Status::TOO_MANY_REQUESTS,
            ErrorCode::Unavailable => Status::BAD_GATEWAY,
            ErrorCode::Timeout => Status::GATEWAY_TIMEOUT,
            ErrorCode::Internal => Status::INTERNAL_SERVER_ERROR,
            _ => Status::FORBIDDEN,
        };
        (status, Json(self.body())).into_response()
    }
}
// Caddy overwrites X-Forwarded-For. Only the local reverse proxy may reach this port.
pub fn ip(h: &HeaderMap) -> IpAddr {
    h.get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit(',').next()?.trim().parse().ok())
        .unwrap_or([127, 0, 0, 1].into())
}
pub fn missing() -> Response {
    (Status::NOT_FOUND, "Not Found\n").into_response()
}
async fn secure(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let status = res.status();
    if (status.is_client_error() || status.is_server_error())
        && status != Status::NOT_FOUND
        && !res
            .headers()
            .get("content-type")
            .is_some_and(|h| h == "application/json")
    {
        res = Fault(if status == Status::PAYLOAD_TOO_LARGE {
            ErrorCode::TooLarge
        } else {
            ErrorCode::Invalid
        })
        .into_response();
    }
    let headers = res.headers_mut();
    for (key, value) in [
        (
            "content-security-policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        ),
        (
            "strict-transport-security",
            "max-age=31536000; includeSubDomains",
        ),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("cache-control", "no-store"),
    ] {
        headers.insert(key, HeaderValue::from_static(value));
    }
    res
}
async fn gate(State((app, web)): State<(App, Router)>, mut req: Request) -> Response {
    let Some((token, path)) = req
        .uri()
        .path_and_query()
        .and_then(|v| v.as_str().strip_prefix("/_p/"))
        .and_then(|s| s.split_once('/'))
    else {
        return missing();
    };
    if !bool::from(
        app.config
            .web
            .entry_token
            .as_bytes()
            .ct_eq(token.as_bytes()),
    ) {
        return missing();
    }
    if let Some(origin) = req.headers().get("origin")
        && origin
            != app
                .config
                .public_url
                .origin()
                .ascii_serialization()
                .as_str()
    {
        return missing();
    }
    let Ok(uri) = format!("/{path}").parse() else {
        return missing();
    };
    *req.uri_mut() = uri;
    web.oneshot(req).await.unwrap()
}
pub fn router(app: App) -> Router {
    let web = Router::new()
        .nest("/ui/v1", ui_api::routes())
        .fallback(static_web::serve)
        .with_state(app.clone());
    Router::new()
        .route("/api/v1/enroll", axum::routing::post(enroll::enroll))
        .route("/api/v1/enroll/{invite_id}", get(enroll::poll))
        .route("/api/v1/device/ws", get(ws_device::upgrade))
        .with_state(app.clone())
        .fallback(gate)
        .with_state((app, web))
        .layer(middleware::from_fn(secure))
}
