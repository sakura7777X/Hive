//! # hive-agent — the housekeeper (管家) on every device
//!
//! Runs as a system service. It keeps the road up (EasyTier via `hive-et`), keeps a line
//! to the front desk, checks every incoming letter against badges and the policy table,
//! does the allowed work (files, commands, process lists), and reports heartbeats.
//!
//! Module map:
//! - state: [`agent`], [`config`], [`paths`], [`identity`], [`store`], [`audit`], [`directory`]
//! - road & desk: [`road`], [`probe`], [`desk`] (connects through [`dial`]), [`heartbeat`]
//! - incoming: [`peer_api`] (road, mutual TLS), [`dispatch`] (every letter), [`files`],
//!   [`exec`], [`relayed`] (commands via the desk run once), [`grants`], [`requests`]
//! - outgoing: [`outgoing`], [`peer_client`], [`ops`]
//! - local: [`local_api`] (desktop app + CLI), [`enroll`], [`update`], [`service`]
//! - roles: [`issuer`] (A), [`lines`] (B), [`cside`] (C)

pub mod agent;
pub mod audit;
pub mod config;
pub mod cside;
pub mod desk;
mod dial;
pub mod directory;
pub mod dispatch;
pub mod enroll;
pub mod exec;
pub mod files;
pub mod grants;
pub mod heartbeat;
pub mod identity;
mod idle;
#[cfg(feature = "manage")]
pub mod issuer;
#[cfg(test)]
mod lifecycle_tests;
#[cfg(feature = "manage")]
pub mod lines;
pub mod local_api;
pub mod logfile;
pub mod ops;
pub mod outgoing;
pub mod paths;
pub mod peer_api;
pub mod peer_client;
pub mod probe;
mod relayed;
pub mod requests;
pub mod road;
pub mod service;
pub mod startup;
pub mod store;
pub mod tls;
pub mod update;

use std::sync::Arc;
use std::time::Duration;

use hive_proto::DeviceId;
use hive_proto::ids::Role;

/// Seconds since the Unix epoch (local clock; never adjusted from the desk — D-11).
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Is `c` an active client on one of our private lines?
pub fn lines_known(agent: &agent::Agent, c: &DeviceId) -> bool {
    #[cfg(feature = "manage")]
    {
        lines::is_line(agent, c)
    }
    #[cfg(not(feature = "manage"))]
    {
        let _ = (agent, c);
        false
    }
}

/// Run every background task until one of them stops (they don't, normally).
pub async fn run(agent: Arc<agent::Agent>) {
    run_service(agent, None).await;
}

pub async fn run_service(agent: Arc<agent::Agent>, trial: Option<startup::Trial>) {
    update::reconcile(&agent);
    let mut tasks = tokio::task::JoinSet::new();
    if let Some(id) = agent.identity() {
        if id.manager_link.is_some() {
            enroll::pin_manager(&agent);
            agent.road.resume(id.device_id.as_str()).await;
        } else {
            tasks.spawn(boot_fallback(agent.clone(), id.device_id));
        }
    }
    tasks.spawn(local_api_task(agent.clone()));
    tasks.spawn(startup::self_check(agent.clone(), trial));
    tasks.spawn(update::automatic(agent.clone()));
    tasks.spawn(peer_api::keep_listening(agent.clone()));
    tasks.spawn(enroll::resume(agent.clone()));
    tasks.spawn(role_workers(agent.clone()));
    tasks.spawn(maintenance(agent.clone()));
    while tasks.join_next().await.is_some() {}
}

/// Race the normal desk worker, not a second connection. Nothing else waits for the desk.
async fn boot_fallback(agent: Arc<agent::Agent>, device: DeviceId) {
    tokio::time::sleep(Duration::from_secs(
        hive_proto::limits::BOOT_DESK_FIRST_SECS,
    ))
    .await;
    agent.road.resume(device.as_str()).await;
}

async fn role_workers(agent: Arc<agent::Agent>) {
    // Enrollment can finish long after the service starts. Never default an unknown role to main.
    let role = agent.wait_role().await;
    if role == Role::C {
        enroll::pin_manager(&agent);
        cside::run(agent).await;
    } else {
        #[cfg(feature = "manage")]
        if role == Role::B {
            lines::refresh(&agent);
        }
        tokio::join!(
            desk::run(agent.clone()),
            desk::heartbeat_loop(agent.clone()),
            probe::run(agent),
        );
    }
}

async fn local_api_task(agent: Arc<agent::Agent>) {
    loop {
        if let Err(e) = local_api::serve(agent.clone()).await {
            tracing::error!("local API stopped: {e}");
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// Hourly chores.
async fn maintenance(agent: Arc<agent::Agent>) {
    tokio::time::sleep(Duration::from_secs(90)).await;
    let mut tick = tokio::time::interval(Duration::from_secs(3600));
    loop {
        tick.tick().await;
        let n = agent.shelves.clean_expired(now());
        if n > 0 {
            tracing::info!("depot: removed {n} expired files");
        }
        #[cfg(feature = "manage")]
        if agent.identity().and_then(|i| i.role()) == Some(Role::B) {
            lines::refresh(&agent);
        }
    }
}
