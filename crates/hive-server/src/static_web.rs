use crate::{http::missing, state::App};
use axum::{
    extract::{Request, State},
    http::{Method, StatusCode},
    response::{IntoResponse, Response},
};
use tower::ServiceExt;
use tower_http::services::ServeDir;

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
    if data.starts_with(&path) {
        return missing();
    }
    let response = ServeDir::new(path).oneshot(req).await.unwrap();
    match response.status() {
        StatusCode::OK | StatusCode::PARTIAL_CONTENT | StatusCode::NOT_MODIFIED => {
            response.into_response()
        }
        _ => missing(),
    }
}
