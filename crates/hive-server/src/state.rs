use crate::{
    audit,
    config::Config,
    db::{self, Db},
    geo::{GeoLookup, MmdbLookup},
    mailbox::{Completions, Waiting},
    now, relay_nodes,
    road::RoadAdmin,
};
use anyhow::{Result, ensure};
use hive_crypto::{ReplayCache, RevocationSet, VerifiedChain, verify_chain};
use hive_proto::{DeviceId, audit::AuditKind, badge::BadgeChain, ui::UiEvent, ws::ServerFrame};
use rusqlite::Connection;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tokio::sync::{broadcast, mpsc};

pub type App = Arc<AppState>;
pub type Channel = mpsc::Sender<ServerFrame>;
type Effect = Box<dyn FnOnce(&AppState) + Send>;

pub struct AppState {
    pub config: Config,
    pub db: Db,
    pub road: Arc<dyn RoadAdmin>,
    pub geo: Arc<dyn GeoLookup>,
    pub replay: Mutex<ReplayCache>,
    pub revocations: Mutex<RevocationSet>,
    pub live: Mutex<HashMap<DeviceId, Channel>>,
    pub waiting: Mutex<HashMap<u64, Waiting>>,
    pub uploads: Arc<Mutex<HashMap<u64, String>>>,
    pub completions: Mutex<Completions>,
    pub events: broadcast::Sender<UiEvent>,
    pub rates: Mutex<HashMap<String, (i64, u32)>>,
    pub pins: Arc<tokio::sync::Semaphore>,
    pub cleanup: tokio::sync::Notify,
    pub rekey: tokio::sync::Notify,
    /// When each device last got its current road config again (rekey redelivery).
    pub redelivered: Mutex<HashMap<DeviceId, i64>>,
    /// When this process started (unix seconds). Devices are still reconnecting for a while
    /// after a restart; the standby relay switch waits for them before switching off.
    pub started_at: i64,
    // Windows must close the SQLite handle before removing its temporary directory.
    #[cfg(test)]
    pub test_dir: Option<tempfile::TempDir>,
}
pub struct Ctx<'a> {
    pub db: &'a Connection,
    pub app: &'a AppState,
    effects: Vec<Effect>,
}
impl AppState {
    pub async fn new(config: Config, road: Arc<dyn RoadAdmin>) -> Result<App> {
        let db = Db::open(config.path(), false).await?;
        let geo: Arc<dyn GeoLookup> = Arc::new(MmdbLookup::new(config.geo_db_path()));
        let init_peers = relay_nodes::initial(&config.road);
        let set = db
            .run(move |db| {
                if db::get::<Vec<hive_proto::envelope::RelayConfig>>(db, "system", "relay_nodes")?
                    .is_none()
                    && !init_peers.is_empty()
                {
                    db::put(db, "system", "relay_nodes", &init_peers)?;
                }
                Ok(match db::get::<String>(db, "system", "revocations")? {
                    Some(s) => RevocationSet::from_json(&s)?,
                    None => RevocationSet::new(),
                })
            })
            .await?;
        Ok(Arc::new(Self {
            db,
            config,
            road,
            geo,
            revocations: Mutex::new(set),
            replay: Mutex::new(ReplayCache::new(65536)),
            live: Mutex::default(),
            waiting: Mutex::default(),
            uploads: Arc::default(),
            completions: Mutex::default(),
            events: broadcast::channel(256).0,
            rates: Mutex::default(),
            pins: Arc::new(tokio::sync::Semaphore::new(2)),
            cleanup: tokio::sync::Notify::new(),
            rekey: tokio::sync::Notify::new(),
            redelivered: Mutex::default(),
            started_at: crate::now(),
            #[cfg(test)]
            test_dir: None,
        }))
    }
    // Commit before publishing anything. Keep the connection lock until all nonblocking
    // effects run, so observers see roster changes and revocations in commit order.
    pub async fn tx<T: Send + 'static>(
        self: &App,
        f: impl FnOnce(&mut Ctx) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let app = self.clone();
        self.db
            .run(move |db| {
                let tx = db.transaction()?;
                let mut ctx = Ctx {
                    db: &tx,
                    app: &app,
                    effects: vec![],
                };
                let result = f(&mut ctx)?;
                let effects = ctx.effects;
                tx.commit()?;
                for effect in effects {
                    effect(&app);
                }
                Ok(result)
            })
            .await
    }
    pub fn verify(&self, chain: &BadgeChain) -> Result<VerifiedChain> {
        Ok(verify_chain(
            chain,
            &self.config.root_pubkey,
            now(),
            &self.revocations.lock().unwrap(),
        )?)
    }
    pub fn rate(&self, key: String, max: u32) -> bool {
        let minute = now() / 60;
        let mut map = self.rates.lock().unwrap();
        map.retain(|_, (t, _)| *t == minute);
        let count = &mut map.entry(key).or_insert((minute, 0)).1;
        *count = count.saturating_add(1);
        *count <= max
    }
    pub fn send(&self, id: &DeviceId, packet: ServerFrame) -> bool {
        let mut live = self.live.lock().unwrap();
        let Some(tx) = live.get(id) else { return false };
        if tx.try_send(packet).is_err() {
            live.remove(id);
            return false;
        }
        true
    }
    pub fn current(&self, id: &DeviceId, tx: &Channel) -> Result<()> {
        ensure!(
            self.live
                .lock()
                .unwrap()
                .get(id)
                .is_some_and(|s| s.same_channel(tx))
        );
        Ok(())
    }
}
impl Ctx<'_> {
    pub fn after(&mut self, f: impl FnOnce(&AppState) + Send + 'static) {
        self.effects.push(Box::new(f));
    }
    pub fn send(&mut self, id: &DeviceId, frame: ServerFrame) {
        let id = id.clone();
        self.after(move |app| {
            app.send(&id, frame);
        });
    }
    pub fn broadcast(&mut self, frame: ServerFrame) {
        self.after(move |app| {
            app.live
                .lock()
                .unwrap()
                .retain(|_, tx| tx.try_send(frame.clone()).is_ok())
        });
    }
    pub fn event(&mut self, e: UiEvent) {
        self.after(move |app| {
            let _ = app.events.send(e);
        });
    }
    pub fn audit(
        &mut self,
        kind: AuditKind,
        actor: Option<&DeviceId>,
        target: Option<&DeviceId>,
        summary: &str,
    ) -> Result<()> {
        self.event(UiEvent::Activity {
            event: audit::append(self.db, kind, actor, target, summary)?,
        });
        Ok(())
    }
}
