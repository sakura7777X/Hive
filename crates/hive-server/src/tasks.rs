use crate::{
    backup, enroll, fallback, heartbeat, now, phone, rollout,
    roster::Device,
    state::{App, Ctx},
};
use anyhow::Result;
use hive_proto::{
    Role,
    limits::{CREDENTIAL_RENEW_BEFORE_SECS, ROAD_CHECK_SECS},
    net::RoadAdmission,
};
use std::time::Duration;
use tokio::time::interval;

fn tick(ctx: &mut Ctx) -> Result<()> {
    fallback::tick(ctx, None)?;
    heartbeat::alerts(ctx)?;
    rollout::tick(ctx, None)?;
    for sql in [
        "DELETE FROM replay WHERE expires<?",
        "DELETE FROM mail WHERE expires<?",
        "DELETE FROM exec_wait WHERE expires<?",
        "DELETE FROM sessions WHERE expires<?",
        "DELETE FROM challenges WHERE expires<?",
    ] {
        ctx.db.execute(sql, [now()])?;
    }
    ctx.app.completions.lock().unwrap().expire(now());
    Ok(())
}
async fn hourly(app: &App) -> Result<()> {
    let ids = app
        .tx(|ctx| {
            heartbeat::rollup(ctx.db, now())?;
            phone::remind(ctx)?;
            let cards = crate::road::admission(ctx.db)? == RoadAdmission::Credential;
            let mut ids = vec![];
            for d in Device::all(ctx.db)? {
                if d.revoked {
                    continue;
                }
                if d.badge.role == Role::A {
                    enroll::push(ctx, d.id())?;
                }
                if cards
                    && d.credential.is_some()
                    && (d.expires < now() + CREDENTIAL_RENEW_BEFORE_SECS || d.lacks_own_group())
                {
                    ids.push(d.badge.device_id);
                }
            }
            Ok(ids)
        })
        .await?;
    for id in ids {
        if app.renew(id).await.is_err() {
            tracing::warn!("credential renewal pending");
        }
    }
    let dir = app.config.data_dir.clone();
    app.db.run(move |db| backup::daily(db, &dir)).await
}
pub fn start(app: App) {
    let worker = app.clone();
    tokio::spawn(async move {
        let mut timer = interval(Duration::from_secs(ROAD_CHECK_SECS));
        loop {
            tokio::select! { _ = timer.tick() => (), _ = worker.rekey.notified() => () }
            if crate::rekey::advance(&worker).await.is_err() {
                tracing::warn!("road rekey pending; will retry");
            }
        }
    });
    let a = app.clone();
    tokio::spawn(async move {
        let mut timer = interval(Duration::from_secs(ROAD_CHECK_SECS));
        loop {
            timer.tick().await;
            if a.tx(tick).await.is_err() {
                tracing::warn!("desk tick failed");
            }
        }
    });
    let a = app.clone();
    tokio::spawn(async move {
        let mut timer = interval(Duration::from_secs(3600));
        loop {
            timer.tick().await;
            if hourly(&a).await.is_err() {
                tracing::warn!("hourly maintenance failed");
            }
        }
    });
    tokio::spawn(async move {
        let mut timer = interval(Duration::from_secs(30));
        loop {
            tokio::select! {_=timer.tick()=>(),_=app.cleanup.notified()=>()}
            if app.retire().await.is_err() {
                tracing::warn!("road cleanup failed");
            }
        }
    });
}
