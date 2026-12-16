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
mod phone;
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

use anyhow::{Result, ensure};
pub use config::Config;
pub use road::{EtRoadAdmin, RoadAdmin};
use std::{path::PathBuf, sync::Arc};
use time::OffsetDateTime;
use tokio::net::TcpListener;
pub use web_auth::valid_pin as valid_web_pin;
use zeroize::Zeroizing;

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

pub async fn set_web_pin(config: Config, pin: Zeroizing<String>) -> Result<()> {
    ensure!(web_auth::valid_pin(&pin));
    let record = tokio::task::spawn_blocking(move || web_auth::make_fixed_pin(&pin)).await??;
    db::Db::open(config.path(), false)
        .await?
        .run(move |db| web_auth::save_fixed_pin(db, &record))
        .await
}

pub async fn clear_web_pin(config: Config) -> Result<()> {
    db::Db::open(config.path(), false)
        .await?
        .run(|db| web_auth::clear_fixed_pin(db))
        .await
}

pub async fn web_pin_status(config: Config) -> Result<bool> {
    db::Db::open(config.path(), false)
        .await?
        .run(|db| web_auth::has_fixed_pin(db))
        .await
}
