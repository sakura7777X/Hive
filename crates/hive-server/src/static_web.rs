use crate::{http::missing, state::App};
use axum::{
    extract::{Request, State},
    http::{Method, StatusCode},
    response::{IntoResponse, Response},
};
use tower::ServiceExt;
use tower_http::services::ServeFile;

pub async fn serve(State(app): State<App>, req: Request) -> Response {
    if !matches!(*req.method(), Method::GET | Method::HEAD) || req.uri().path().starts_with("/ui/")
    {
        return missing();
    }
    let root = &app.config.web.web_root;
    let Ok(path) = tokio::fs::canonicalize(root).await else {
        return missing();
    };
    let Ok(data) = tokio::fs::canonicalize(&app.config.data_dir).await else {
        return missing();
    };
    if data.starts_with(&path) || path.starts_with(data.join("backups")) {
        return missing();
    }
    // Only serve bundled assets. Resolve symlinks before opening, including index.html.
    let name = req.uri().path().trim_start_matches('/');
    let name = if name.is_empty() { "index.html" } else { name };
    if name
        .split('/')
        .any(|p| p.is_empty() || p.starts_with('.') || p.contains(['\\', ':', '%']))
    {
        return missing();
    }
    let Ok(asset) = tokio::fs::canonicalize(path.join(name)).await else {
        return missing();
    };
    if !asset.starts_with(&path) || !tokio::fs::metadata(&asset).await.is_ok_and(|m| m.is_file()) {
        return missing();
    }
    let response = ServeFile::new(asset).oneshot(req).await.unwrap();
    match response.status() {
        StatusCode::OK | StatusCode::PARTIAL_CONTENT | StatusCode::NOT_MODIFIED => {
            response.into_response()
        }
        _ => missing(),
    }
}
