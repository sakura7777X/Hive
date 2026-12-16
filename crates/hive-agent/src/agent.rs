//! Shared state of the running agent and its main loop.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use hive_crypto::{ReplayCache, RevocationSet};
use hive_proto::audit::AuditKind;
use hive_proto::badge::BadgeBody;
use hive_proto::heartbeat::{Busy, Heartbeat, Metrics};
use hive_proto::ids::{DeviceId, Platform};
use hive_proto::net::OpenPorts;
use hive_proto::ui::{LocalSettings, UiEvent};
use hive_proto::ws::Notification;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

use crate::audit::Audit;
use crate::config::AgentConfig;
use crate::desk::DeskLink;
use crate::directory::Directory;
use crate::files::Shelves;
use crate::grants::Grants;
use crate::identity::Identity;
use crate::paths::Paths;
use crate::peer_client::PeerClient;
use crate::road::Road;
use crate::store::Store;
use crate::tls::PinStore;

pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Work in progress (for heartbeats and idle detection).
#[derive(Default)]
pub struct BusyCounters {
    transfers: Arc<AtomicU32>,
    execs: Arc<AtomicU32>,
    pub shells: AtomicU32,
    gate: Arc<tokio::sync::RwLock<()>>,
}

impl BusyCounters {
    pub fn snapshot(&self) -> Busy {
        Busy {
            transfers: self.transfers.load(Ordering::Relaxed),
            execs: self.execs.load(Ordering::Relaxed),
            shells: self.shells.load(Ordering::Relaxed),
            user_idle_secs: crate::idle::user_idle_secs(),
        }
    }

    pub(crate) async fn transfer(&self) -> BusyGuard {
        self.start(&self.transfers).await
    }

    pub(crate) async fn exec(&self) -> BusyGuard {
        self.start(&self.execs).await
    }

    async fn start(&self, counter: &Arc<AtomicU32>) -> BusyGuard {
        let permit = self.gate.clone().read_owned().await;
        counter.fetch_add(1, Ordering::Relaxed);
        BusyGuard {
            counter: counter.clone(),
            _permit: permit,
        }
    }

    pub(crate) fn reserve(&self) -> Option<tokio::sync::RwLockWriteGuard<'_, ()>> {
        let permit = self.gate.try_write().ok()?;
        (self.shells.load(Ordering::Relaxed) == 0).then_some(permit)
    }
}

/// RAII guard for one busy unit.
pub(crate) struct BusyGuard {
    counter: Arc<AtomicU32>,
    _permit: tokio::sync::OwnedRwLockReadGuard<()>,
}

impl BusyGuard {
    pub(crate) fn until_sent(self, body: axum::body::Body) -> axum::body::Body {
        use futures::StreamExt;
        axum::body::Body::from_stream(body.into_data_stream().map(move |chunk| {
            let _hold = &self;
            chunk
        }))
    }
}

impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

pub struct Agent {
    pub cfg: AgentConfig,
    pub paths: Paths,
    pub store: Store,
    pub audit: Audit,
    pub shelves: Shelves,
    pub grants: Grants,
    pub directory: Directory,
    pub road: Road,
    pub desk: DeskLink,
    pub revocations: RwLock<RevocationSet>,
    pub replay: Mutex<ReplayCache>,
    pub busy: BusyCounters,
    pub(crate) calm: Mutex<crate::idle::Calm>,
    pub execs: Mutex<HashMap<String, (DeviceId, CancellationToken)>>,
    pub(crate) relayed: crate::relayed::Relayed,
    pub ui_events: broadcast::Sender<UiEvent>,
    pub notifications: Mutex<VecDeque<Notification>>,
    pub clock_skew: AtomicI64,
    pub hb_seq: AtomicU64,
    pub last_metrics: Mutex<Option<Metrics>>,
    /// The last road status and when it was read, see [`Agent::recent_road_status`].
    road_seen: Mutex<Option<(std::time::Instant, hive_proto::heartbeat::RoadStatus)>>,
    pub(crate) local_bound: AtomicBool,
    pub(crate) confirmed: AtomicBool,
    pub(crate) installing: tokio::sync::Mutex<()>,
    /// Held by the one background task that keeps asking about a waiting enrollment.
    pub(crate) enroll_asker: tokio::sync::Mutex<()>,
    /// Wakes that task early (a new code was entered).
    pub(crate) enroll_kick: tokio::sync::Notify,
    pub(crate) update_ready: tokio::sync::Notify,
    pub(crate) rollback_order: Option<hive_proto::Nonce>,
    pub(crate) update_key: Option<hive_proto::PublicKey>,
    pub local_token: String,
    /// Open dashboard event streams of the desktop app (drives `UiSubscribe`).
    pub ui_subscribers: AtomicUsize,
    identity: RwLock<Option<Identity>>,
    /// Held while an identity is checked, saved and swapped in, so two writers (a new code
    /// and a late answer about the old one) never interleave.
    identity_writes: std::sync::Mutex<()>,
    identity_changed: tokio::sync::Notify,
    peers: RwLock<Option<PeerClient>>,
    settings: RwLock<LocalSettings>,
    next_note: AtomicU64,
    /// The state folder's lock, held as long as this agent lives (see `open`).
    _writer: std::fs::File,
}

/// Another process keeps this state folder: the service (or a previous run still
/// stopping), or a tool working without the service.
#[derive(Debug)]
pub struct StateInUse;

impl std::fmt::Display for StateInUse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("another Hive agent process is using this device's state; try again shortly")
    }
}

impl std::error::Error for StateInUse {}

/// Lock the state folder for this process, or `StateInUse`.
fn take_state(paths: &Paths) -> anyhow::Result<std::fs::File> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(paths.writer_lock())?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(StateInUse.into()),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

impl Agent {
    /// Open this device's state for this process, which then keeps it alone until the agent
    /// is dropped: one process at a time reads and changes the identity, so nothing reads
    /// a request, and saves it back over a newer one another process saved meanwhile
    /// (review Q-01). `StateInUse` when another process keeps it. Reading only (`hive-agent
    /// status`) goes through `Identity::peek` instead.
    pub fn open(cfg: AgentConfig) -> anyhow::Result<Arc<Self>> {
        crate::tls::install_provider();
        let paths = Paths::resolve(&cfg);
        paths.prepare()?;
        let writer = take_state(&paths)?;
        let store = Store::open(&paths.database())?;
        let identity = Identity::load(&paths)?;
        let revocations = std::fs::read_to_string(paths.revocations())
            .ok()
            .and_then(|t| RevocationSet::from_json(&t).ok())
            .unwrap_or_default();
        let pins = Arc::new(PinStore::default());
        let directory = Directory::new(pins);
        if let Ok(t) = std::fs::read_to_string(paths.directory()) {
            directory.load_json(&t);
        }
        let mut settings = store
            .kv_get("settings")?
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or(LocalSettings {
                public_shelf_open: true,
                update_window: Some((3, 5)),
                notify_file_arrived: true,
                road_open: Default::default(),
            });
        // Local/RPC ports can move between boots. Fail closed if they now overlap.
        settings.road_open = crate::road::normalize_ports(&cfg, &settings.road_open)
            .unwrap_or_else(|_| {
                tracing::warn!("invalid saved road ports; disabling extra ports");
                OpenPorts::default()
            });
        let local_token = load_or_create_token(&paths)?;
        let (ui_events, _) = broadcast::channel(256);
        let agent = Arc::new(Agent {
            road: Road::new(paths.clone(), cfg.clone(), settings.road_open.clone()),
            audit: Audit::new(store.clone()),
            shelves: Shelves::new(paths.clone(), store.clone()),
            grants: Grants::new(store.clone()),
            desk: DeskLink::new(),
            directory,
            revocations: RwLock::new(revocations),
            replay: Mutex::new(ReplayCache::new(100_000)),
            busy: BusyCounters::default(),
            calm: Mutex::default(),
            execs: Mutex::new(HashMap::new()),
            relayed: Default::default(),
            ui_events,
            notifications: Mutex::new(VecDeque::new()),
            clock_skew: AtomicI64::new(0),
            hb_seq: AtomicU64::new(0),
            last_metrics: Mutex::new(None),
            road_seen: Default::default(),
            local_bound: AtomicBool::new(false),
            confirmed: AtomicBool::new(false),
            installing: tokio::sync::Mutex::new(()),
            enroll_asker: tokio::sync::Mutex::new(()),
            enroll_kick: tokio::sync::Notify::new(),
            update_ready: tokio::sync::Notify::new(),
            rollback_order: crate::startup::rollback_order(),
            update_key: crate::update::BUILTIN_UPDATE_KEY
                .and_then(|s| hive_proto::PublicKey::parse(s).ok()),
            local_token,
            ui_subscribers: AtomicUsize::new(0),
            identity: RwLock::new(None),
            identity_writes: std::sync::Mutex::new(()),
            identity_changed: tokio::sync::Notify::new(),
            peers: RwLock::new(None),
            settings: RwLock::new(settings),
            next_note: AtomicU64::new(1),
            _writer: writer,
            cfg,
            paths,
            store,
        });
        // Taken as read, not saved again: opening must never write (a `status` run next to
        // the service would put back what it read over what the service saved since, review
        // P-02), and a record an older version wrote stays as it was until the next real
        // change (an automatic rollback finds its own layout, review P-05).
        if let Some(id) = identity {
            agent.activate_identity(id);
        }
        Ok(agent)
    }

    /// `open` for the service: while another process still keeps the state (a previous
    /// run stopping, a tool working without the service), wait for it instead of giving up,
    /// so the service never runs next to another writer and never exits over it.
    pub async fn open_service(cfg: AgentConfig) -> anyhow::Result<Arc<Self>> {
        let mut told = false;
        loop {
            match Self::open(cfg.clone()) {
                Err(e) if e.downcast_ref::<StateInUse>().is_some() => {
                    if !told {
                        tracing::warn!("waiting for another process to release the state");
                        told = true;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                }
                other => return other,
            }
        }
    }

    pub fn identity(&self) -> Option<Identity> {
        self.identity.read().ok().and_then(|g| g.clone())
    }

    pub(crate) async fn wait_role(&self) -> hive_proto::Role {
        loop {
            if let Some(role) = self
                .identity()
                .filter(Identity::is_ready)
                .and_then(|i| i.role())
            {
                return role;
            }
            self.identity_changed.notified().await;
        }
    }

    /// Install a (new) identity: saves it, refreshes the peer client and folders.
    pub fn set_identity(&self, id: Identity) {
        let _writing = self
            .identity_writes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.install_identity(id);
    }

    /// Change the identity from its current value (`None` on a machine never set up): `f`
    /// returns the new one, or `None` to leave it as it is. Checked, saved and installed
    /// under the same lock as `set_identity`, so a change made meanwhile is never
    /// overwritten; unlike `set_identity`, nothing changes unless it was saved.
    /// Returns whether `f` changed it.
    pub fn update_identity(
        &self,
        f: impl FnOnce(Option<&Identity>) -> Option<Identity>,
    ) -> anyhow::Result<bool> {
        let _writing = self
            .identity_writes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(next) = f(self.identity().as_ref()) else {
            return Ok(false);
        };
        next.save(&self.paths)?;
        self.activate_identity(next);
        Ok(true)
    }

    fn install_identity(&self, id: Identity) {
        if let Err(e) = id.save(&self.paths) {
            tracing::error!("saving identity failed: {e}");
        }
        self.activate_identity(id);
    }

    fn activate_identity(&self, id: Identity) {
        if let Some(role) = id.role() {
            self.shelves.ensure_layout(role);
        }
        match PeerClient::new(
            &id.key,
            self.directory.pins(),
            self.road.no_tun().then_some(self.cfg.peer_port),
        ) {
            Ok(pc) => {
                if let Ok(mut p) = self.peers.write() {
                    *p = Some(pc);
                }
            }
            Err(e) => tracing::error!("peer client: {e}"),
        }
        if let Ok(mut g) = self.identity.write() {
            *g = Some(id);
            self.identity_changed.notify_one();
        }
    }

    /// Identity and badge, or an error if this device has no badge yet.
    pub fn me(&self) -> anyhow::Result<(Identity, BadgeBody)> {
        let id = self
            .identity()
            .ok_or_else(|| anyhow::anyhow!("this device is not set up yet"))?;
        let badge = id
            .badge
            .clone()
            .ok_or_else(|| anyhow::anyhow!("this device has no badge yet"))?;
        Ok((id, badge))
    }

    pub fn peers(&self) -> Option<PeerClient> {
        self.peers.read().ok().and_then(|p| p.clone())
    }

    pub fn settings(&self) -> LocalSettings {
        self.settings
            .read()
            .map(|s| s.clone())
            .unwrap_or(LocalSettings {
                public_shelf_open: true,
                update_window: None,
                notify_file_arrived: true,
                road_open: Default::default(),
            })
    }

    pub(crate) fn save_settings(&self, s: &LocalSettings) -> anyhow::Result<()> {
        self.store.kv_set("settings", &serde_json::to_string(s)?)?;
        if let Ok(mut g) = self.settings.write() {
            g.clone_from(s);
        }
        Ok(())
    }

    pub(crate) fn audit_road_ports(&self, ports: &OpenPorts) {
        let device = self.identity().map(|id| id.device_id);
        let mut summary = String::from("road ports:");
        for (protocol, list) in [("tcp", &ports.tcp), ("udp", &ports.udp)] {
            if !list.is_empty() {
                let numbers = list
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                summary.push_str(&format!(" {protocol} {numbers}"));
            }
        }
        for (protocol, list) in [("own-tcp", &ports.own_tcp), ("own-udp", &ports.own_udp)] {
            if !list.is_empty() {
                let ranges = list
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                summary.push_str(&format!(" {protocol} {ranges}"));
            }
        }
        if ports.is_empty() {
            summary.push_str(" none");
        }
        self.audit.record(
            AuditKind::RoadPorts,
            device.as_ref(),
            device.as_ref(),
            summary,
            serde_json::json!(ports),
        );
    }

    pub fn policy_settings(&self) -> hive_proto::policy::TargetSettings {
        hive_proto::policy::TargetSettings {
            x_public_open: self.settings().public_shelf_open,
        }
    }

    pub fn save_revocations(&self) {
        if let Ok(set) = self.revocations.read() {
            let _ =
                crate::paths::write_private(&self.paths.revocations(), set.to_json().as_bytes());
        }
    }

    pub fn save_directory(&self) {
        let _ = crate::paths::write_private(
            &self.paths.directory(),
            self.directory.to_json().as_bytes(),
        );
    }

    /// Local notification (shown by the desktop app; never contains secrets).
    pub fn notify(
        &self,
        level: hive_proto::ws::NotifyLevel,
        kind: &str,
        title: impl Into<String>,
        body: impl Into<String>,
    ) {
        let n = Notification {
            id: self.next_note.fetch_add(1, Ordering::Relaxed),
            at: crate::now(),
            level,
            title: title.into(),
            body: body.into(),
            device: self.identity().map(|i| i.device_id),
            kind: kind.into(),
        };
        if let Ok(mut q) = self.notifications.lock() {
            if q.len() >= 200 {
                q.pop_front();
            }
            q.push_back(n.clone());
        }
        let _ = self
            .ui_events
            .send(UiEvent::Notification { notification: n });
    }

    /// EasyTier hostname of the VPS's main node (= the S device id), for telling paths
    /// through the VPS apart. A configured value wins.
    pub fn vps_hostname(&self) -> Option<String> {
        self.cfg.vps_hostname.clone().or_else(|| {
            self.directory
                .all()
                .into_iter()
                .find(|p| p.role == hive_proto::Role::S && !p.revoked)
                .map(|p| p.device_id.to_string())
        })
    }

    /// Current road status. Not cheap: it runs a few `easytier-cli` queries, and each costs
    /// about 0.3 s of CPU time.
    pub async fn road_status(&self) -> hive_proto::heartbeat::RoadStatus {
        let road = self.road.status(self.vps_hostname()).await;
        *self.road_seen.lock().unwrap() = Some((std::time::Instant::now(), road.clone()));
        road
    }

    /// The road status for showing, where a few seconds do not matter: an open window asks
    /// for it all the time.
    pub async fn recent_road_status(&self) -> hive_proto::heartbeat::RoadStatus {
        use hive_proto::heartbeat::RoadMode;
        let seen = self.road_seen.lock().unwrap().clone();
        match seen {
            Some((at, road))
                if at.elapsed() < std::time::Duration::from_secs(10)
                    && (road.mode == RoadMode::Stopped) == self.road.is_stopped() =>
            {
                road
            }
            _ => self.road_status().await,
        }
    }

    /// Build this device's heartbeat.
    pub async fn heartbeat(&self, metrics: Metrics) -> Option<Heartbeat> {
        let road = self.road_status().await;
        self.heartbeat_with(metrics, road)
    }

    /// Build this device's heartbeat from an already measured road status.
    pub fn heartbeat_with(
        &self,
        metrics: Metrics,
        road: hive_proto::heartbeat::RoadStatus,
    ) -> Option<Heartbeat> {
        let id = self.identity()?;
        if let Ok(mut m) = self.last_metrics.lock() {
            *m = Some(metrics.clone());
        }
        let skew = self.clock_skew.load(Ordering::Relaxed);
        Some(Heartbeat {
            v: hive_proto::PROTO_VERSION,
            device_id: id.device_id,
            seq: self.hb_seq.fetch_add(1, Ordering::Relaxed),
            at: crate::now(),
            agent_version: AGENT_VERSION.into(),
            update_confirmed: self.confirmed.load(Ordering::Acquire),
            rollback_order: self.rollback_order.clone(),
            platform: Platform::current(),
            hostname: crate::heartbeat::hostname(),
            metrics,
            road,
            busy: self.busy.snapshot(),
            clock_skew_secs: Some(skew),
        })
    }
}

fn load_or_create_token(paths: &Paths) -> anyhow::Result<String> {
    let p = paths.local_token();
    if let Ok(t) = std::fs::read_to_string(&p) {
        let t = t.trim().to_string();
        if t.len() >= 32 {
            return Ok(t);
        }
    }
    let t = hive_crypto::rand::random_hex(64);
    crate::paths::write_private(&p, t.as_bytes())?;
    crate::paths::share_with_local_users(&p);
    Ok(t)
}

#[cfg(test)]
pub(crate) fn test_pair(dir: &std::path::Path) -> [Arc<Agent>; 2] {
    use hive_crypto::issue::{IssuerKey, issue_badge};
    use hive_proto::badge::{HolderKind, Issuer};
    use hive_proto::ids::Role;

    let root = hive_crypto::RootKey::from_seed_for_tests(hive_crypto::random_bytes());
    let pair = ["first", "second"].map(|name| {
        let agent = Agent::open(AgentConfig {
            state_dir: Some(dir.join(name)),
            ..Default::default()
        })
        .unwrap();
        let mut id = Identity::create(&agent.paths, name.parse().unwrap(), name.into()).unwrap();
        id.root = Some(root.public());
        let badge = BadgeBody {
            v: 1,
            device_id: id.device_id.clone(),
            name: name.into(),
            role: Role::A,
            manager: None,
            holder: HolderKind::Agent,
            pubkey: id.key.public(),
            enc_pubkey: Some(id.enc.public()),
            issuer: Issuer::Root,
            issued_at: crate::now() - 7200,
            valid_until: crate::now() + 86400,
            serial: hive_crypto::new_serial(),
        };
        let chain = issue_badge(IssuerKey::Root(&root), badge).unwrap();
        id.install_chain(chain, &RevocationSet::new(), crate::now())
            .unwrap();
        agent.set_identity(id);
        agent
    });
    for (agent, peer) in [(&pair[0], &pair[1]), (&pair[1], &pair[0])] {
        let (_, b) = peer.me().unwrap();
        agent.directory.set_desk(vec![hive_proto::ws::PeerEntry {
            device_id: b.device_id,
            name: b.name,
            pubkey: b.pubkey,
            enc_pubkey: b.enc_pubkey,
            role: b.role,
            manager: None,
            ipv4: None,
            peer_port: 7443,
            revoked: false,
        }]);
    }
    pair
}
