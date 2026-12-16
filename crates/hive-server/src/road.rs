use crate::{
    config::Road,
    db::get,
    now, rekey,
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
    net::{OWN_GROUP, RoadAdmission},
};
use rusqlite::{Connection, params};
use std::sync::Arc;
use uuid::Uuid;

pub fn admission(db: &Connection) -> Result<RoadAdmission> {
    Ok(get(db, "system", "admission")?.unwrap_or_default())
}

pub fn generation(db: &Connection) -> Result<u64> {
    Ok(get(db, "system", "generation")?.unwrap_or_default())
}

pub trait RoadAdmin: Send + Sync {
    /// Returns the new card's secret.
    fn issue(&self, card: CredentialRequest) -> BoxFuture<'_, Result<String>>;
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
    fn issue(&self, req: CredentialRequest) -> BoxFuture<'_, Result<String>> {
        Box::pin(async move {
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
    //
    // `regroup`: also replace a working card of the owner's computer that does not carry the
    // owner's group yet (D-27). Never at the door: a device with a working card must get in
    // even while EasyTier cannot make cards.
    pub async fn provision<T: Send + 'static>(
        self: &App,
        regroup: bool,
        check: impl Fn(&Ctx) -> Result<BadgeBody> + Send + Sync + 'static,
        finish: impl FnOnce(&mut Ctx, BadgeBody, Option<Card>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let check = Arc::new(check);
        let first = check.clone();
        let (badge, reserved, started) = self
            .tx(move |ctx| {
                let b = first(ctx)?;
                let member =
                    b.holder == HolderKind::Agent && matches!(b.role, Role::X | Role::B | Role::D);
                let old = Device::find(ctx.db, &b.device_id)?;
                if let Some(d) = &old {
                    d.matches(&b)?;
                }
                let mode = admission(ctx.db)?;
                if mode == RoadAdmission::Shared && (member || b.role == Role::A) {
                    rekey::start_delivery(ctx)?;
                }
                let mut reserved = None;
                if member
                    && mode == RoadAdmission::Credential
                    && !rekey::waiting(ctx.db)?
                    && old.is_none_or(|d| {
                        d.credential.is_none()
                            || d.expires < now() + CREDENTIAL_RENEW_BEFORE_SECS
                            || (regroup && d.lacks_own_group())
                    })
                {
                    let id = Uuid::new_v4().to_string();
                    ctx.db.execute(
                        "INSERT INTO retire VALUES(?,?,?,NULL)",
                        params![id, b.device_id.as_str(), now() + 120],
                    )?;
                    reserved = Some(id);
                }
                Ok((b, reserved, generation(ctx.db)?))
            })
            .await?;
        let card = if let Some(id) = reserved {
            let secret = self
                .road
                .issue(CredentialRequest {
                    credential_id: id.clone(),
                    ttl_secs: CREDENTIAL_TTL_SECS as u64,
                    allow_relay: matches!(badge.role, Role::B | Role::D),
                    groups: if badge.role == Role::X {
                        vec![OWN_GROUP.into()]
                    } else {
                        vec![]
                    },
                    reusable: false,
                })
                .await?;
            Some(Card { id, secret })
        } else {
            None
        };
        self.tx(move |ctx| {
            if generation(ctx.db)? != started {
                if let Some(card) = card {
                    ctx.db
                        .execute("UPDATE retire SET deadline=0 WHERE credential=?", [card.id])?;
                    ctx.after(|s| s.cleanup.notify_one());
                }
                // Commit the accelerated retirement even though the caller must retry.
                return Ok(Err(anyhow::anyhow!("road changed; retry")));
            }
            ensure!(check(ctx)? == badge);
            Ok(Ok(finish(ctx, badge, card)?))
        })
        .await?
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
            true,
            move |ctx| {
                let d = Device::load(ctx.db, &id)?;
                ensure!(d.valid_main());
                Ok(ctx.app.verify(&d.chain)?.leaf)
            },
            |ctx, b, card| {
                let mut d = Device::load(ctx.db, &b.device_id)?;
                let new_address = d.assignment.is_none();
                d.assign(ctx, card)?;
                d.save(ctx)?;
                if new_address && d.assignment.is_some() {
                    crate::roster::changed(ctx)?;
                }
                Ok(())
            },
        )
        .await
    }
}
