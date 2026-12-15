mod audit;
mod backup;
mod config;
mod db;
mod enroll;
mod fallback;
mod geo;
mod heartbeat;
mod holds;
mod http;
mod inbox;
mod lights;
mod mailbox;
#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod mock;
mod network;
mod notify;
mod rekey;
mod relay_nodes;
mod revocation;
mod road;
mod rollout;
mod roster;
mod server_letters;
mod sse;
mod state;
mod static_web;
mod tasks;
#[cfg(test)]
mod tests;
mod ui_api;
mod web_auth;
mod ws_device;

use anyhow::Result;
pub use config::Config;
pub use road::{EtRoadAdmin, RoadAdmin};
use std::{path::PathBuf, sync::Arc};
use time::OffsetDateTime;
use tokio::net::TcpListener;

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

pub async fn serve(listener: TcpListener, config: Config, road: Arc<dyn RoadAdmin>) -> Result<()> {
    let app = state::AppState::new(config, road).await?;
    tasks::start(app.clone());
    axum::serve(listener, http::router(app)).await?;
    Ok(())
}

pub async fn backup(config: Config, out: PathBuf) -> Result<()> {
    db::Db::open(config.path(), false)
        .await?
        .run(move |db| backup::backup(db, &out))
        .await
}

pub async fn check(config: Config) -> Result<()> {
    db::Db::open(config.path(), false)
        .await?
        .run(audit::check)
        .await
}
