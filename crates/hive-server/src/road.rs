use crate::{
    config::Road,
    now,
    roster::Device,
    state::{App, AppState, Ctx},
};
use anyhow::{Result, ensure};
use futures::future::BoxFuture;
use hive_et::cli::{CredentialRequest, EtCli};
use hive_proto::{
    DeviceId, Role,
    badge::{BadgeBody, HolderKind},
    limits::{CREDENTIAL_RENEW_BEFORE_SECS, CREDENTIAL_TTL_SECS},
};
use rusqlite::params;
use std::sync::Arc;
use uuid::Uuid;

pub trait RoadAdmin: Send + Sync {
    fn issue(&self, id: String, ttl: u64, allow_relay: bool) -> BoxFuture<'_, Result<String>>;
    fn revoke(&self, id: String) -> BoxFuture<'_, Result<()>>;
    fn list(&self) -> BoxFuture<'_, Result<Vec<String>>>;
}
pub struct EtRoadAdmin(EtCli);
impl EtRoadAdmin {
    pub fn new(r: &Road) -> Self {
        Self(EtCli::new(&r.cli_bin, r.rpc_portal.to_string()).instance(&r.instance))
    }
}
impl RoadAdmin for EtRoadAdmin {
    fn issue(&self, id: String, ttl: u64, allow_relay: bool) -> BoxFuture<'_, Result<String>> {
        Box::pin(async move {
            let req = CredentialRequest {
                credential_id: id,
                ttl_secs: ttl,
                allow_relay,
                groups: vec![],
                reusable: false,
            };
            let c = self.0.credential_generate(&req).await?;
            ensure!(c.credential_id == req.credential_id && !c.credential_secret.is_empty());
            Ok(c.credential_secret)
        })
    }
    fn revoke(&self, id: String) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move { Ok(self.0.credential_revoke(&id).await?) })
    }
    fn list(&self) -> BoxFuture<'_, Result<Vec<String>>> {
        Box::pin(async move {
            Ok(self
                .0
                .credential_list()
                .await?
                .into_iter()
                .map(|c| c.credential_id)
                .collect())
        })
    }
}
pub struct Card {
    pub id: String,
    pub secret: String,
}
impl AppState {
    // Validate twice across the asynchronous RPC. A rejected or interrupted operation
    // leaves a durable cleanup job rather than an untracked live credential.
    pub async fn provision<T: Send + 'static>(
        self: &App,
        check: impl Fn(&Ctx) -> Result<BadgeBody> + Send + Sync + 'static,
        finish: impl FnOnce(&mut Ctx, BadgeBody, Option<Card>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let check = Arc::new(check);
        let first = check.clone();
        let (badge, reserved) = self
            .tx(move |ctx| {
                let b = first(ctx)?;
                let member =
                    b.holder == HolderKind::Agent && matches!(b.role, Role::X | Role::B | Role::D);
                let old = Device::find(ctx.db, &b.device_id)?;
                if let Some(d) = &old {
                    d.matches(&b)?;
                }
                let mut reserved = None;
                if member && old.is_none_or(|d| d.expires < now() + CREDENTIAL_RENEW_BEFORE_SECS) {
                    let id = Uuid::new_v4().to_string();
                    ctx.db.execute(
                        "INSERT INTO retire VALUES(?,?,?,NULL)",
                        params![id, b.device_id.as_str(), now() + 120],
                    )?;
                    reserved = Some(id);
                }
                Ok((b, reserved))
            })
            .await?;
        let card = if let Some(id) = reserved {
            let secret = self
                .road
                .issue(
                    id.clone(),
                    CREDENTIAL_TTL_SECS as u64,
                    matches!(badge.role, Role::B | Role::D),
                )
                .await?;
            Some(Card { id, secret })
        } else {
            None
        };
        self.tx(move |ctx| {
            ensure!(check(ctx)? == badge);
            finish(ctx, badge, card)
        })
        .await
    }
    pub async fn retire(self: &App) -> Result<()> {
        let ids = self
            .db
            .run(|db| {
                Ok(db
                    .prepare("SELECT credential FROM retire WHERE deadline<=?")?
                    .query_map([now()], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?)
            })
            .await?;
        for id in ids {
            if self.road.revoke(id.clone()).await.is_ok()
                || self.road.list().await.is_ok_and(|ids| !ids.contains(&id))
            {
                self.db
                    .run(move |db| {
                        db.execute("DELETE FROM retire WHERE credential=?", [id])?;
                        Ok(())
                    })
                    .await?;
            } else {
                tracing::warn!("road revocation pending; will retry");
            }
        }
        Ok(())
    }
    pub async fn renew(self: &App, id: DeviceId) -> Result<()> {
        self.provision(
            move |ctx| {
                let d = Device::load(ctx.db, &id)?;
                ensure!(!d.revoked);
                Ok(ctx.app.verify(&d.chain)?.leaf)
            },
            |ctx, b, card| {
                let mut d = Device::load(ctx.db, &b.device_id)?;
                d.assign(ctx, card)?;
                d.save(ctx)?;
                Ok(())
            },
        )
        .await
    }
}

#[cfg(test)]
#[derive(Default)]
pub struct MockRoadAdmin(pub std::sync::Mutex<std::collections::HashMap<String, (u64, bool)>>);
#[cfg(test)]
impl RoadAdmin for MockRoadAdmin {
    fn issue(&self, id: String, ttl: u64, relay: bool) -> BoxFuture<'_, Result<String>> {
        self.0.lock().unwrap().insert(id, (ttl, relay));
        Box::pin(async { Ok(hive_crypto::rand::random_secret_b64()) })
    }
    fn revoke(&self, id: String) -> BoxFuture<'_, Result<()>> {
        self.0.lock().unwrap().remove(&id);
        Box::pin(async { Ok(()) })
    }
    fn list(&self) -> BoxFuture<'_, Result<Vec<String>>> {
        Box::pin(async { Ok(self.0.lock().unwrap().keys().cloned().collect()) })
    }
}
