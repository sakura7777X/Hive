//! The out-of-band line to the front desk (WSS). Plan §8.2–8.3:
//! reconnect with 1, 2, 4 … 60 s backoff plus jitter; never "give up" or delete anything.
//! While disconnected the road keeps running on the last configuration.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use futures::{SinkExt, StreamExt};
use hive_proto::envelope::{Action, DeskReply, Letter, Reply};
use hive_proto::ids::Platform;
use hive_proto::limits::DESK_FRAME_MAX;
use hive_proto::signed::Signed;
use hive_proto::ws::{DeviceFrame, ServerFrame, ws_auth_message};
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;

use crate::agent::{AGENT_VERSION, Agent};
use crate::relayed::Seen;

/// What came back for a letter sent through the desk.
#[derive(Debug)]
pub enum DeskAnswer {
    Reply {
        reply: Signed<Reply>,
        body: Option<Vec<u8>>,
    },
    Desk(DeskReply),
}

enum Waiter {
    Letter(oneshot::Sender<DeskAnswer>),
    Receipt(oneshot::Sender<()>),
    Ui(oneshot::Sender<(u16, serde_json::Value)>),
}

/// Handle used by the rest of the agent to talk to the desk.
pub struct DeskLink {
    tx: Mutex<Option<mpsc::Sender<DeviceFrame>>>,
    waiters: Mutex<HashMap<u64, Waiter>>,
    next_ref: AtomicU64,
    connected: AtomicBool,
}

impl Default for DeskLink {
    fn default() -> Self {
        Self::new()
    }
}

impl DeskLink {
    pub fn new() -> Self {
        Self {
            tx: Mutex::new(None),
            waiters: Mutex::new(HashMap::new()),
            next_ref: AtomicU64::new(1),
            connected: AtomicBool::new(false),
        }
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    fn sender(&self) -> Option<mpsc::Sender<DeviceFrame>> {
        self.tx.lock().ok().and_then(|t| t.clone())
    }

    /// Fire-and-forget frame (heartbeats, reports). Dropped while disconnected.
    pub fn send(&self, f: DeviceFrame) -> bool {
        match self.sender() {
            Some(tx) => tx.try_send(f).is_ok(),
            None => false,
        }
    }

    /// A request is submitted once the desk commits it, not when the target wakes.
    pub async fn queue_request(&self, letter: Letter) -> anyhow::Result<()> {
        let tx = self
            .sender()
            .ok_or_else(|| anyhow::anyhow!("front desk unreachable"))?;
        let client_ref = self.next_ref.fetch_add(1, Ordering::Relaxed);
        let (receipt, rx) = oneshot::channel();
        self.waiters
            .lock()
            .unwrap()
            .insert(client_ref, Waiter::Receipt(receipt));
        let result = tokio::time::timeout(Duration::from_secs(30), async {
            tx.send(DeviceFrame::Send {
                client_ref,
                letter,
                body_b64: None,
            })
            .await
            .map_err(|_| anyhow::anyhow!("front desk unreachable"))?;
            rx.await
                .map_err(|_| anyhow::anyhow!("request not acknowledged"))
        })
        .await;
        self.waiters.lock().unwrap().remove(&client_ref);
        result.map_err(|_| anyhow::anyhow!("no receipt in time"))?
    }

    /// Send a letter via the desk and wait for the answer.
    pub async fn letter(
        &self,
        letter: Letter,
        body: Option<Vec<u8>>,
        wait: Duration,
    ) -> anyhow::Result<DeskAnswer> {
        let tx = self
            .sender()
            .ok_or_else(|| anyhow::anyhow!("front desk unreachable"))?;
        let client_ref = self.next_ref.fetch_add(1, Ordering::Relaxed);
        let (otx, orx) = oneshot::channel();
        if let Ok(mut w) = self.waiters.lock() {
            w.insert(client_ref, Waiter::Letter(otx));
        }
        let body_b64 = body.map(|b| STANDARD.encode(b));
        tx.send(DeviceFrame::Send {
            client_ref,
            letter,
            body_b64,
        })
        .await
        .map_err(|_| anyhow::anyhow!("front desk unreachable"))?;
        let res = tokio::time::timeout(wait, orx).await;
        if let Ok(mut w) = self.waiters.lock() {
            w.remove(&client_ref);
        }
        match res {
            Ok(Ok(a)) => Ok(a),
            Ok(Err(_)) => anyhow::bail!("connection to the front desk dropped"),
            Err(_) => anyhow::bail!("no answer in time"),
        }
    }

    /// Read-only UI API request on behalf of the local desktop app.
    pub async fn ui_query(&self, path: &str) -> anyhow::Result<(u16, serde_json::Value)> {
        let tx = self
            .sender()
            .ok_or_else(|| anyhow::anyhow!("front desk unreachable"))?;
        let query_ref = self.next_ref.fetch_add(1, Ordering::Relaxed);
        let (otx, orx) = oneshot::channel();
        if let Ok(mut w) = self.waiters.lock() {
            w.insert(query_ref, Waiter::Ui(otx));
        }
        tx.send(DeviceFrame::UiQuery {
            query_ref,
            path: path.to_string(),
        })
        .await
        .map_err(|_| anyhow::anyhow!("front desk unreachable"))?;
        let res = tokio::time::timeout(Duration::from_secs(15), orx).await;
        if let Ok(mut w) = self.waiters.lock() {
            w.remove(&query_ref);
        }
        match res {
            Ok(Ok(a)) => Ok(a),
            _ => anyhow::bail!("no answer from the front desk"),
        }
    }

    fn resolve_letter(&self, r: u64, a: DeskAnswer) {
        let mut w = self.waiters.lock().unwrap();
        if matches!(w.get(&r), Some(Waiter::Letter(_)))
            && let Some(Waiter::Letter(tx)) = w.remove(&r)
        {
            let _ = tx.send(a);
        }
    }

    fn receipt(&self, r: u64) {
        let mut w = self.waiters.lock().unwrap();
        if matches!(w.get(&r), Some(Waiter::Receipt(_)))
            && let Some(Waiter::Receipt(tx)) = w.remove(&r)
        {
            let _ = tx.send(());
        }
    }

    fn resolve_ui(&self, r: u64, status: u16, body: serde_json::Value) {
        if let Some(Waiter::Ui(tx)) = self.waiters.lock().ok().and_then(|mut w| w.remove(&r)) {
            let _ = tx.send((status, body));
        }
    }

    fn set_tx(&self, tx: Option<mpsc::Sender<DeviceFrame>>) {
        self.connected.store(tx.is_some(), Ordering::Relaxed);
        if let Ok(mut g) = self.tx.lock() {
            *g = tx;
        }
        if !self.is_connected()
            && let Ok(mut w) = self.waiters.lock()
        {
            w.clear(); // dropping senders wakes every waiter with an error
        }
    }
}

/// `https://x` → `wss://x/api/v1/device/ws` (`http` → `ws` for local testing).
pub fn ws_url(server: &str) -> String {
    let base = server.trim_end_matches('/');
    let base = if let Some(rest) = base.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        base.to_string()
    };
    format!("{base}/api/v1/device/ws")
}

/// Keep the desk line up forever.
pub async fn run(agent: Arc<Agent>) {
    let mut backoff = 1u64;
    loop {
        let ready = agent
            .identity()
            .filter(|i| i.is_ready())
            .and_then(|i| i.server.clone().map(|s| (i, s)));
        let Some((id, server)) = ready else {
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        };
        let started = tokio::time::Instant::now();
        let ended = session(&agent, &id, &server).await;
        if let Err(e) = &ended {
            tracing::info!("front desk: {e}");
        }
        // The wait grows only while connecting keeps failing, not with every drop of a line
        // that had worked.
        if ended.is_ok() || started.elapsed() > STEADY {
            backoff = 1;
        }
        agent.desk.set_tx(None);
        let jitter = (hive_crypto::new_serial() % 1000) as u64;
        tokio::time::sleep(Duration::from_millis(backoff * 1000 + jitter)).await;
        backoff = (backoff * 2).min(hive_proto::limits::RECONNECT_MAX_SECS);
    }
}

async fn apply_welcome(agent: &Agent, hostname: &str, welcome: ServerFrame) -> anyhow::Result<()> {
    match welcome {
        ServerFrame::Welcome {
            assignments,
            directory,
            revocations,
            restores,
            ..
        } => {
            store_revocations(agent, &revocations, &restores);
            #[cfg(feature = "manage")]
            let pruned = crate::lines::mark_revoked(agent);
            agent.directory.set_desk(directory);
            agent.save_directory();
            let applied = !assignments.is_empty()
                && match agent.apply_networks(hostname, Some(assignments)).await {
                    Ok(()) => true,
                    Err(e) => {
                        tracing::warn!("road config from the desk was refused: {e}");
                        false
                    }
                };
            #[cfg(feature = "manage")]
            if pruned {
                if !applied && let Err(e) = agent.apply_networks(hostname, None).await {
                    tracing::warn!("could not update road after removing revoked client: {e}");
                }
                crate::lines::refresh(agent);
            }
            #[cfg(not(feature = "manage"))]
            let _ = applied;
            Ok(())
        }
        ServerFrame::Error { code, .. } => anyhow::bail!("desk refused us: {code:?}"),
        _ => anyhow::bail!("unexpected handshake frame"),
    }
}

/// A connection that lasted this long had worked.
const STEADY: Duration = Duration::from_secs(45);

/// Whether the whole machine was paused between two looks at the clocks (cloud sandboxes are,
/// when idle; a laptop sleeps): its own clock stops, the wall clock does not. The connection
/// is then usually dead without either end being told, so it is not worth waiting for.
fn was_paused(own: Duration, wall: Duration) -> bool {
    wall > own + Duration::from_secs(20)
}

async fn session(
    agent: &Arc<Agent>,
    id: &crate::identity::Identity,
    server: &str,
) -> anyhow::Result<()> {
    let url = ws_url(server);
    let ws_config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(DESK_FRAME_MAX))
        .max_frame_size(Some(DESK_FRAME_MAX));
    let ws = crate::dial::websocket(&url, ws_config).await?;
    let (mut sink, mut stream) = ws.split();

    // --- handshake
    let challenge = tokio::time::timeout(Duration::from_secs(10), next_frame(&mut stream))
        .await
        .map_err(|_| anyhow::anyhow!("no challenge"))??;
    let ServerFrame::Challenge {
        nonce, server_time, ..
    } = challenge
    else {
        anyhow::bail!("unexpected first frame");
    };
    agent
        .clock_skew
        .store(crate::now() - server_time, Ordering::Relaxed);
    let chain = id
        .chain
        .clone()
        .ok_or_else(|| anyhow::anyhow!("no badge"))?;
    let hello = DeviceFrame::Hello {
        chain,
        sig: id.key.sign_raw(&ws_auth_message(&nonce, &id.device_id)),
        agent_version: AGENT_VERSION.into(),
        rollback_order: agent.rollback_order.clone(),
        platform: Platform::current(),
        hostname: crate::heartbeat::hostname(),
        peer_port: Some(agent.cfg.peer_port),
    };
    sink.send(Message::text(serde_json::to_string(&hello)?))
        .await?;
    let welcome = tokio::time::timeout(Duration::from_secs(10), next_frame(&mut stream))
        .await
        .map_err(|_| anyhow::anyhow!("no welcome"))??;
    apply_welcome(agent, id.device_id.as_str(), welcome).await?;
    tracing::info!("connected to the front desk");

    // --- running session
    let (tx, mut rx) = mpsc::channel::<DeviceFrame>(256);
    agent.desk.set_tx(Some(tx.clone()));
    let inbox_agent = agent.clone();
    tokio::spawn(async move {
        if crate::requests::sync_pending(&inbox_agent).await.is_err() {
            tracing::debug!("pending request sync unavailable");
        }
    });
    if agent.ui_subscribers.load(Ordering::Relaxed) > 0 {
        let _ = tx.send(DeviceFrame::UiSubscribe { on: true }).await;
    }
    // Only now can frames be queued: report a B's private lines on every (re)connect, so
    // the standby relay's whitelist catches up with lines added while we were away.
    #[cfg(feature = "manage")]
    if id.role() == Some(hive_proto::ids::Role::B) {
        crate::lines::refresh(agent);
    }
    let (road_tx, road_rx) = mpsc::channel::<Vec<hive_proto::net::NetworkAssignment>>(8);
    tokio::spawn(apply_assignments(agent.clone(), tx.clone(), road_rx));
    let mut last_seen = tokio::time::Instant::now();
    let mut watchdog = tokio::time::interval(Duration::from_secs(5));
    let mut clocks = (std::time::Instant::now(), std::time::SystemTime::now());
    loop {
        tokio::select! {
            out = rx.recv() => {
                let Some(f) = out else { break };
                sink.send(Message::text(serde_json::to_string(&f)?)).await?;
            }
            msg = stream.next() => {
                let Some(msg) = msg else { break };
                let msg = msg?;
                last_seen = tokio::time::Instant::now();
                let text = match msg {
                    Message::Text(t) => t.to_string(),
                    Message::Ping(p) => { sink.send(Message::Pong(p)).await?; continue; }
                    Message::Close(_) => break,
                    _ => continue,
                };
                match serde_json::from_str::<ServerFrame>(&text) {
                    // Road configs go through one worker, in the order they were sent
                    // (review F-29): a late, older snapshot must never win.
                    Ok(ServerFrame::Assignments { assignments }) => {
                        if road_tx.send(assignments).await.is_err() {
                            break;
                        }
                    }
                    Ok(frame) => {
                        let agent = agent.clone();
                        let tx = tx.clone();
                        tokio::spawn(async move { handle_frame(agent, tx, frame).await });
                    }
                    Err(e) => tracing::debug!("unknown desk frame: {e}"),
                }
            }
            _ = watchdog.tick() => {
                if last_seen.elapsed() > Duration::from_secs(70) {
                    anyhow::bail!("front desk went silent");
                }
                let wall = clocks.1.elapsed().unwrap_or_default();
                if was_paused(clocks.0.elapsed(), wall) {
                    anyhow::bail!("this machine was paused; connecting again");
                }
                clocks = (std::time::Instant::now(), std::time::SystemTime::now());
            }
        }
    }
    Ok(())
}

async fn next_frame<S>(stream: &mut S) -> anyhow::Result<ServerFrame>
where
    S: futures::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    while let Some(m) = stream.next().await {
        if let Message::Text(t) = m? {
            return Ok(serde_json::from_str(&t)?);
        }
    }
    anyhow::bail!("connection closed")
}

fn store_revocations(
    agent: &Agent,
    notices: &[hive_proto::revocation::RevocationNotice],
    restores: &[Signed<hive_proto::revocation::Restore>],
) {
    let Some(root) = agent.identity().and_then(|i| i.root) else {
        return;
    };
    let now = crate::now();
    let mut changed = false;
    if let Ok(mut set) = agent.revocations.write() {
        for n in notices {
            match set.add_notice(n, &root, now) {
                Ok(new) => changed |= new,
                Err(e) => tracing::warn!("ignored a revocation: {e}"),
            }
        }
        for r in restores {
            if let Ok(new) = set.add_restore(r, &root) {
                changed |= new;
            }
        }
    }
    if changed {
        agent.save_revocations();
    }
}

async fn apply_revocations(
    agent: &Agent,
    notices: &[hive_proto::revocation::RevocationNotice],
    restores: &[Signed<hive_proto::revocation::Restore>],
) {
    store_revocations(agent, notices, restores);
    #[cfg(feature = "manage")]
    crate::lines::drop_revoked(agent).await;
}

/// How long EasyTier may take to come up with a new config before we stop waiting to
/// confirm it (the desk then retires the old credential on its own, an hour later).
const ROAD_READY_TIMEOUT: Duration = Duration::from_secs(30);

/// Apply only the newest queued snapshot, and confirm it to the desk only once EasyTier
/// runs with it and it is saved (review F-07): the desk retires the old credential when we
/// confirm, so confirming too early could leave us with nothing that works.
async fn apply_assignments(
    agent: Arc<Agent>,
    tx: mpsc::Sender<DeviceFrame>,
    mut rx: mpsc::Receiver<Vec<hive_proto::net::NetworkAssignment>>,
) {
    while let Some(mut assignments) = rx.recv().await {
        while let Ok(newer) = rx.try_recv() {
            assignments = newer;
        }
        // Don't replay a disconnected session's backlog over the next Welcome.
        if tx.is_closed() {
            break;
        }
        let Some(id) = agent.identity() else { continue };
        let revs: Vec<(String, u64)> = assignments
            .iter()
            .map(|a| (a.id.clone(), a.revision))
            .collect();
        if let Err(e) = agent
            .apply_networks(id.device_id.as_str(), Some(assignments))
            .await
        {
            tracing::warn!("road config refused: {e}");
            continue;
        }
        if let Err(e) = agent.road.wait_ready(ROAD_READY_TIMEOUT).await {
            tracing::warn!("new road config not confirmed: {e}");
            continue;
        }
        for (id, revision) in revs {
            let _ = tx
                .send(DeviceFrame::AssignmentApplied { id, revision })
                .await;
        }
    }
}

async fn handle_frame(agent: Arc<Agent>, tx: mpsc::Sender<DeviceFrame>, frame: ServerFrame) {
    match frame {
        ServerFrame::Assignments { .. } => {} // ordered: see `apply_assignments`
        ServerFrame::Directory { peers } => {
            agent.directory.set_desk(peers);
            agent.save_directory();
        }
        ServerFrame::Revocations {
            revocations,
            restores,
        } => apply_revocations(&agent, &revocations, &restores).await,
        ServerFrame::Deliver {
            relay_id,
            letter,
            body_b64,
        } => {
            let answer = |reply, body_b64| DeviceFrame::Reply {
                relay_id,
                reply,
                body_b64,
            };
            let command = letter
                .envelope
                .decode_unverified()
                .ok()
                .filter(|e| e.action == Action::ExecRun)
                .map(|e| e.id);
            match command.as_ref().map(|id| agent.relayed.delivered(id)) {
                None | Some(Seen::New) => {}
                Some(Seen::Running) => return, // it answers when it is done
                Some(Seen::Done(reply)) => {
                    let _ = tx.send(answer(*reply, None)).await;
                    return;
                }
            }
            let body = body_b64.and_then(|b| STANDARD.decode(b).ok());
            let out =
                crate::dispatch::handle(&agent, letter, crate::dispatch::Via::Desk, body).await;
            if let Some(id) = &command {
                agent.relayed.answered(id, &out.reply);
            }
            let body_b64 = out.body.map(|b| STANDARD.encode(b));
            if let Err(unsent) = tx.send(answer(out.reply, body_b64)).await {
                // The line was replaced while we worked: use the one there is now. (If there
                // is none, the desk delivers the letter again when we are back.)
                agent.desk.send(unsent.0);
            }
        }
        ServerFrame::DeliverReply {
            client_ref,
            reply,
            body_b64,
        } => {
            let body = body_b64.and_then(|b| STANDARD.decode(b).ok());
            agent
                .desk
                .resolve_letter(client_ref, DeskAnswer::Reply { reply, body });
        }
        ServerFrame::DeskReply { client_ref, reply } => agent
            .desk
            .resolve_letter(client_ref, DeskAnswer::Desk(reply)),
        ServerFrame::SendAck { client_ref, .. } => agent.desk.receipt(client_ref),
        ServerFrame::UiAnswer {
            query_ref,
            status,
            body,
        } => agent.desk.resolve_ui(query_ref, status, body),
        ServerFrame::UiEvent { event } => {
            let _ = agent.ui_events.send(event);
        }
        ServerFrame::EnrollPending { devices, browsers } => {
            #[cfg(feature = "manage")]
            crate::issuer::handle_pending(&agent, &tx, devices, browsers).await;
            #[cfg(not(feature = "manage"))]
            let _ = (devices, browsers);
        }
        ServerFrame::RenewPending { chains } => {
            #[cfg(feature = "manage")]
            crate::issuer::handle_renewals(&agent, &tx, chains).await;
            #[cfg(not(feature = "manage"))]
            let _ = chains;
        }
        ServerFrame::BadgeRenewed { chain } => {
            if let Some(mut id) = agent.identity() {
                let res = {
                    let set = agent
                        .revocations
                        .read()
                        .map(|s| s.clone())
                        .unwrap_or_default();
                    id.install_chain(chain, &set, crate::now())
                };
                match res {
                    Ok(()) => {
                        agent.set_identity(id);
                        tracing::info!("badge renewed");
                    }
                    Err(e) => tracing::warn!("renewed badge refused: {e}"),
                }
            }
        }
        ServerFrame::Rollout {
            manifest,
            order,
            stage,
            targets,
            issuer_chain,
        } => {
            if crate::update::offer(&agent, manifest, order, stage, targets, issuer_chain).is_err()
            {
                tracing::warn!("invalid rollout delivery");
            }
        }
        ServerFrame::Notify { notification } => {
            let _ = agent
                .ui_events
                .send(hive_proto::ui::UiEvent::Notification { notification });
        }
        ServerFrame::Ping { at } => {
            agent.clock_skew.store(crate::now() - at, Ordering::Relaxed);
            let _ = tx.send(DeviceFrame::Pong { at: crate::now() }).await;
        }
        ServerFrame::Error { code, message } => tracing::warn!("desk error: {code:?} {message}"),
        ServerFrame::Challenge { .. } | ServerFrame::Welcome { .. } => {}
    }
}

/// Heartbeats every 30 s, also forwarded by a B for its Cs (see `lines`).
///
/// The road is checked with every beat, and every `ROAD_CHECK_SECS` while things move; when
/// the set of devices we can reach (or the relays we hang on) changes, the heartbeat goes out
/// at once, so the desk can switch the standby relay without waiting for the next beat (plan
/// §7.3). It is not checked that often all the time: each look costs about a second of CPU,
/// which alone throttled a small server (2026-12-16).
pub async fn heartbeat_loop(agent: Arc<Agent>) {
    use hive_proto::limits::{HEARTBEAT_SECS, ROAD_CHECK_SECS};
    let mut sampler = crate::heartbeat::Sampler::new(&agent.paths.shelves);
    let mut tick = tokio::time::interval(Duration::from_secs(ROAD_CHECK_SECS));
    let mut last_sent: Option<tokio::time::Instant> = None;
    let mut last_sig = String::new();
    let mut moved = tokio::time::Instant::now();
    loop {
        let probed = tokio::select! {
            _ = tick.tick() => false,
            _ = agent.road.probe_changed() => true,
        };
        let due = last_sent.is_none_or(|t| t.elapsed() >= Duration::from_secs(HEARTBEAT_SECS));
        if !due && !probed && moved.elapsed() >= CALM_AFTER {
            continue;
        }
        let road = agent.road_status().await;
        let sig = reach_signature(&road);
        if sig != last_sig {
            moved = tokio::time::Instant::now();
        }
        if !due && sig == last_sig {
            continue;
        }
        let metrics = tokio::task::block_in_place(|| sampler.sample_for(&agent));
        if let Some(hb) = agent.heartbeat_with(metrics, road) {
            agent.desk.send(DeviceFrame::Heartbeat { hb });
            last_sent = Some(tokio::time::Instant::now());
            last_sig = sig;
        }
    }
}

/// So long after the last change the road counts as calm and is looked at once per beat.
const CALM_AFTER: Duration = Duration::from_secs(120);

/// Which devices each network reaches and which relays it hangs on — the part of the road
/// status that matters for the standby relay switch (latencies change all the time).
fn reach_signature(road: &hive_proto::heartbeat::RoadStatus) -> String {
    use hive_proto::net::PathKind;
    let mut parts: Vec<String> = Vec::new();
    for n in &road.networks {
        // The generation too: the desk waits for it during a rekey (review G-02).
        parts.push(format!("{}:{}:{:?}", n.id, n.running, n.generation));
        for p in &n.peers {
            if p.path != PathKind::Unreachable {
                let who = p
                    .device
                    .as_ref()
                    .map(|d| d.to_string())
                    .or_else(|| p.ipv4.clone())
                    .unwrap_or_default();
                parts.push(format!("{}>{who}", n.id));
            }
        }
        for r in &n.relays {
            parts.push(format!("{}@{r}", n.id));
        }
    }
    parts.sort();
    parts.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use hive_proto::envelope::Action;
    use hive_proto::exec::{ExecEvent, ExecParams, ExecResult};
    use hive_proto::grant::{AccessRequest, PendingRequest, RequestKind};

    #[test]
    fn a_paused_machine_is_noticed_by_its_clocks() {
        let s = Duration::from_secs;
        assert!(was_paused(s(5), s(125)));
        assert!(!was_paused(s(5), s(5)));
        // A busy machine is late by both clocks; a small clock correction is no pause.
        assert!(!was_paused(s(90), s(90)));
        assert!(!was_paused(s(5), s(15)));
        // The wall clock was set back.
        assert!(!was_paused(s(5), s(0)));
    }

    #[tokio::test(start_paused = true)]
    async fn rekey_burst_applies_only_the_newest_queued_set() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let [a, _] = crate::agent::test_pair(dir.path());
        let (tx, mut replies) = mpsc::channel(8);
        let (push, pending) = mpsc::channel(8);
        for rev in 1..=3 {
            push.send(vec![crate::lifecycle_tests::main_road(rev)])
                .await
                .unwrap();
        }
        drop(push);
        apply_assignments(a.clone(), tx, pending).await;
        assert_eq!(a.road.applies.load(Ordering::Relaxed), 1);
        assert_eq!(a.road.assignments()[0].generation, 3);
        // No EasyTier binary: applying alone must never acknowledge a card.
        assert!(replies.recv().await.is_none());
        a.road.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn boot_uses_saved_road_only_if_welcome_did_not_apply() {
        use crate::lifecycle_tests::main_road;
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let [online, offline] = crate::agent::test_pair(dir.path());
        let mut boots = vec![];
        for saved in [online, offline] {
            crate::paths::write_private(
                &saved.paths.assignments(),
                &serde_json::to_vec(&[main_road(1)]).unwrap(),
            )
            .unwrap();
            // A restart: the process that saved it is gone before the next one opens it.
            let cfg = saved.cfg.clone();
            drop(saved);
            let agent = Agent::open(cfg).unwrap();
            let id = agent.identity().unwrap();
            let fallback = tokio::spawn(crate::boot_fallback(agent.clone(), id.device_id.clone()));
            boots.push((agent, fallback));
        }
        tokio::task::yield_now().await;
        let online = &boots[0].0;
        let id = online.identity().unwrap();
        tokio::time::advance(Duration::from_secs(
            hive_proto::limits::BOOT_DESK_FIRST_SECS - 1,
        ))
        .await;
        assert!(
            boots
                .iter()
                .all(|(a, _)| a.road.applies.load(Ordering::Relaxed) == 0)
        );
        let welcome = ServerFrame::Welcome {
            device_id: id.device_id.clone(),
            server_time: crate::now(),
            assignments: vec![main_road(2)],
            directory: vec![],
            revocations: vec![],
            restores: vec![],
        };
        apply_welcome(online, id.device_id.as_str(), welcome)
            .await
            .unwrap();
        tokio::time::advance(Duration::from_secs(1)).await;
        for ((a, task), generation) in boots.into_iter().zip([2, 1]) {
            task.await.unwrap();
            assert_eq!(a.road.applies.load(Ordering::Relaxed), 1);
            assert_eq!(a.road.assignments()[0].generation, generation);
            a.road.stop().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_in_the_boot_window_sticks_until_start() {
        use crate::lifecycle_tests::main_road;
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let [saved, _] = crate::agent::test_pair(dir.path());
        crate::paths::write_private(
            &saved.paths.assignments(),
            &serde_json::to_vec(&[main_road(1)]).unwrap(),
        )
        .unwrap();
        let cfg = saved.cfg.clone();
        drop(saved);
        let agent = Agent::open(cfg).unwrap();
        let id = agent.identity().unwrap().device_id;
        let fallback = tokio::spawn(crate::boot_fallback(agent.clone(), id.clone()));
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(2)).await;
        agent.road.stop().await;
        assert!(agent.road.is_stopped());
        tokio::time::advance(Duration::from_secs(
            hive_proto::limits::BOOT_DESK_FIRST_SECS,
        ))
        .await;
        fallback.await.unwrap();
        // A Welcome while stopped is kept, not run (review G-07).
        let welcome = ServerFrame::Welcome {
            device_id: id.clone(),
            server_time: crate::now(),
            assignments: vec![main_road(2)],
            directory: vec![],
            revocations: vec![],
            restores: vec![],
        };
        apply_welcome(&agent, id.as_str(), welcome).await.unwrap();
        assert_eq!(agent.road.applies.load(Ordering::Relaxed), 0);
        assert!(agent.road.is_stopped());
        agent.road.start(id.as_str()).await;
        assert!(!agent.road.is_stopped());
        assert_eq!(agent.road.applies.load(Ordering::Relaxed), 1);
        assert_eq!(agent.road.assignments()[0].generation, 2);
        agent.road.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn relayed_exec_recovers_signed_result_without_resubmission() {
        let dir = tempfile::tempdir().unwrap();
        let [a, b] = crate::agent::test_pair(dir.path());
        let target = b.identity().unwrap();
        for seconds in [44, 60, 180, 1000] {
            let (tx, mut rx) = mpsc::channel(8);
            a.desk.set_tx(Some(tx));
            let mut params: ExecParams =
                serde_json::from_value(serde_json::json!({"argv":["test"]})).unwrap();
            if seconds == 1000 {
                params.timeout_secs = Some(1100);
            }
            let mut exits = 0;
            let call = crate::ops::exec(&a, &target.device_id, params, |ev| {
                if matches!(ev, ExecEvent::Exit { .. }) {
                    exits += 1;
                }
            });
            let desk = async {
                let Some(DeviceFrame::Send {
                    client_ref, letter, ..
                }) = rx.recv().await
                else {
                    panic!()
                };
                let e = letter.envelope.decode_unverified().unwrap();
                assert_eq!(e.action, Action::ExecRun);
                assert!(e.expires_at - e.issued_at <= 900);
                let result = ExecResult {
                    exit_code: Some(0),
                    timed_out: false,
                    cancelled: false,
                    duration_ms: seconds * 1000,
                    stdout: String::new(),
                    stderr: String::new(),
                    truncated: false,
                    stdout_bytes: 0,
                    stderr_bytes: 0,
                    output_sha256: hive_crypto::sha256_hex(&[]),
                };
                let reply = target.letters().unwrap().reply(
                    &e.from,
                    &e.id,
                    Ok(serde_json::to_value(result).unwrap()),
                    crate::now(),
                );
                let start = tokio::time::Instant::now();
                if seconds == 44 {
                    tokio::time::sleep(Duration::from_secs(seconds)).await;
                    a.desk
                        .resolve_letter(client_ref, DeskAnswer::Reply { reply, body: None });
                    return;
                }
                loop {
                    let Some(DeviceFrame::Send {
                        client_ref, letter, ..
                    }) = rx.recv().await
                    else {
                        panic!()
                    };
                    let q = hive_crypto::verify_by(
                        &letter.envelope,
                        &a.identity().unwrap().key.public(),
                    )
                    .unwrap();
                    assert_eq!(serde_json::to_value(q.action).unwrap(), "exec.result");
                    assert_ne!(q.id, e.id);
                    assert_eq!(q.params["exec_id"], e.id.as_str());
                    let done = start.elapsed().as_secs() >= seconds;
                    a.desk.resolve_letter(
                        client_ref,
                        DeskAnswer::Desk(DeskReply {
                            in_reply_to: q.id,
                            ok: true,
                            error: None,
                            result: if done {
                                serde_json::to_value(&reply).unwrap()
                            } else {
                                serde_json::Value::Null
                            },
                        }),
                    );
                    if done {
                        break;
                    }
                }
            };
            let (_, result) = tokio::try_join!(
                async {
                    desk.await;
                    Ok(())
                },
                call
            )
            .unwrap();
            assert_eq!(result.duration_ms, seconds * 1000);
            assert_eq!(exits, 1);
        }
    }

    #[tokio::test]
    async fn a_relayed_command_runs_once_and_its_answer_gets_through() {
        let dir = tempfile::tempdir().unwrap();
        let [a, b] = crate::agent::test_pair(dir.path());
        let target = b.identity().unwrap();
        let file = dir.path().join("runs.txt");
        let runs = || std::fs::read(&file).map_or(0, |t| t.iter().filter(|c| **c == b'x').count());
        // The same words to sh and to PowerShell.
        let params =
            serde_json::json!({"script": format!("echo x >> '{}'; sleep 1", file.display())});
        let letter = a.identity().unwrap().letters().unwrap().letter(
            hive_proto::Recipient::Device(target.device_id.clone()),
            Action::ExecRun,
            &params,
            crate::now(),
            120,
            None,
            None,
        );
        let id = letter.envelope.decode_unverified().unwrap().id;
        let deliver = |tx: &mpsc::Sender<DeviceFrame>| {
            let frame = ServerFrame::Deliver {
                relay_id: 7,
                letter: letter.clone(),
                body_b64: None,
            };
            handle_frame(b.clone(), tx.clone(), frame)
        };
        let answer = |f: Option<DeviceFrame>| match f {
            Some(DeviceFrame::Reply { reply, .. }) => {
                hive_crypto::verify_reply(&reply, &target.key.public(), &id).unwrap()
            }
            other => panic!("{other:?}"),
        };

        // The line drops while the command runs, and the desk delivers the letter again.
        let (old, gone) = mpsc::channel(4);
        let running = tokio::spawn(deliver(&old));
        while runs() == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        drop(gone);
        let (tx, mut rx) = mpsc::channel(4);
        b.desk.set_tx(Some(tx.clone()));
        deliver(&tx).await;
        assert!(rx.try_recv().is_err(), "it is still running");
        running.await.unwrap();
        assert!(answer(rx.recv().await).ok);
        // That answer got lost too: the next delivery gets it again.
        deliver(&tx).await;
        assert!(answer(rx.recv().await).ok);

        // After a restart nothing in memory remembers the letter.
        b.relayed.forget();
        *b.replay.lock().unwrap() = hive_crypto::ReplayCache::new(10);
        deliver(&tx).await;
        let refused = answer(rx.recv().await);
        assert_eq!(
            refused.error.unwrap().code,
            hive_proto::envelope::ErrorCode::Replay
        );
        assert_eq!(runs(), 1);
    }

    #[tokio::test]
    async fn sync_after_an_hour_imports_only_live_signed_requests_once() {
        let dir = tempfile::tempdir().unwrap();
        let [a, b] = crate::agent::test_pair(dir.path());
        let sender = a.identity().unwrap();
        let target = b.identity().unwrap();
        let then = crate::now() - 3600;
        let mut req = AccessRequest {
            v: 1,
            id: hive_crypto::new_nonce(),
            from: sender.device_id.clone(),
            to: target.device_id.clone(),
            kind: RequestKind::Application {
                text: "test".into(),
            },
            reason: String::new(),
            issued_at: then,
            expires_at: then + 86400,
        };
        let signed = sender.key.sign(&req);
        let stale = sender.letters().unwrap().letter(
            hive_proto::Recipient::Device(req.to.clone()),
            Action::RequestSubmit,
            &signed,
            then,
            900,
            None,
            None,
        );
        assert!(crate::dispatch::open(&b, &stale, &crate::dispatch::Via::Desk).is_err());
        let expected = req.id.clone();
        let mut records = vec![signed];
        req.id = hive_crypto::new_nonce();
        records.push(target.key.sign(&req));
        req.id = hive_crypto::new_nonce();
        req.expires_at = then + 60;
        records.push(sender.key.sign(&req));
        records.sort_by_key(|s| s.decode_unverified().unwrap().id.to_string());
        let page = serde_json::to_value(
            records
                .into_iter()
                .map(|signed| PendingRequest {
                    signed,
                    chain: sender.chain.clone().unwrap(),
                })
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let (tx, mut rx) = mpsc::channel(4);
        b.desk.set_tx(Some(tx));
        let desk = async {
            for result in [
                page.clone(),
                serde_json::json!([]),
                page,
                serde_json::json!([]),
            ] {
                let Some(DeviceFrame::Send {
                    client_ref, letter, ..
                }) = rx.recv().await
                else {
                    panic!()
                };
                let e = hive_crypto::verify_by(&letter.envelope, &target.key.public()).unwrap();
                assert_eq!(e.action, Action::RequestSync);
                assert_eq!(e.to, hive_proto::Recipient::Server);
                assert!(e.issued_at > then && e.expires_at - e.issued_at <= 900);
                b.desk.resolve_letter(
                    client_ref,
                    DeskAnswer::Desk(DeskReply {
                        in_reply_to: e.id,
                        ok: true,
                        error: None,
                        result,
                    }),
                );
            }
        };
        let sync = async {
            for _ in 0..2 {
                crate::requests::sync_pending(&b).await.unwrap();
            }
        };
        tokio::join!(desk, sync);
        let inbox = crate::requests::inbox(&b);
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].id, expected);
        assert_eq!(b.notifications.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn request_ack_persists_outbox_without_recipient_reply() {
        let dir = tempfile::tempdir().unwrap();
        let [a, b] = crate::agent::test_pair(dir.path());
        let to = b.identity().unwrap().device_id;
        let (tx, mut rx) = mpsc::channel(4);
        a.desk.set_tx(Some(tx.clone()));
        let submit = crate::requests::submit_request(
            &a,
            &to,
            RequestKind::Application {
                text: "test".into(),
            },
            String::new(),
            86400,
        );
        let desk = async {
            let Some(DeviceFrame::Send { client_ref, .. }) = rx.recv().await else {
                panic!()
            };
            handle_frame(
                a.clone(),
                tx,
                ServerFrame::SendAck {
                    client_ref,
                    relay_id: 1,
                },
            )
            .await;
        };
        let (req, ()) =
            tokio::time::timeout(Duration::from_secs(2), async { tokio::join!(submit, desk) })
                .await
                .unwrap();
        let req = req.unwrap();
        assert!(rx.try_recv().is_err());
        let state: String = a
            .store
            .with(|c| {
                c.query_row(
                    "SELECT state FROM outbox WHERE id=?",
                    [req.id.as_str()],
                    |r| r.get(0),
                )
            })
            .unwrap();
        assert_eq!(state, "queued");
    }

    #[test]
    fn signature_ignores_latency_but_not_reachability() {
        use hive_proto::heartbeat::{NetStatus, PeerLink, RoadMode, RoadStatus};
        use hive_proto::net::PathKind;
        let link = |ms: u32, path: PathKind| PeerLink {
            device: hive_proto::DeviceId::parse("b2-7f3a").ok(),
            ipv4: Some("10.88.0.2".into()),
            path,
            latency_ms: Some(ms),
            loss_pct: None,
        };
        let road = |l: PeerLink, relays: Vec<String>| RoadStatus {
            mode: RoadMode::Tun,
            et_version: None,
            networks: vec![NetStatus {
                id: "main".into(),
                running: true,
                ipv4: None,
                peers: vec![l],
                nodes: vec![],
                relays,
                generation: None,
            }],
            open_ports: Default::default(),
            desk_only: false,
        };
        let a = reach_signature(&road(link(10, PathKind::Direct), vec![]));
        let b = reach_signature(&road(link(80, PathKind::Fallback), vec![]));
        let c = reach_signature(&road(link(10, PathKind::Unreachable), vec![]));
        let d = reach_signature(&road(link(10, PathKind::Direct), vec!["node-1".into()]));
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
    }

    #[test]
    fn urls() {
        assert_eq!(
            ws_url("https://hive.example.com/"),
            "wss://hive.example.com/api/v1/device/ws"
        );
        assert_eq!(
            ws_url("http://127.0.0.1:8080"),
            "ws://127.0.0.1:8080/api/v1/device/ws"
        );
    }

    #[cfg(feature = "manage")]
    async fn setup_b_with_two_cs(
        dir: &std::path::Path,
    ) -> (
        Arc<Agent>,
        hive_crypto::DeviceKey,
        hive_proto::badge::BadgeChain,
        hive_proto::DeviceId,
        hive_proto::badge::BadgeChain,
        hive_proto::DeviceId,
        hive_proto::badge::BadgeChain,
    ) {
        use hive_crypto::issue::{IssuerKey, issue_badge};
        use hive_proto::badge::{BadgeBody, HolderKind, Issuer, default_validity_secs};
        use hive_proto::ids::Role;
        use hive_proto::invite::{C_INVITE_CODE_PREFIX, CInviteCode};
        use hive_proto::signed::decode_code;

        let root = hive_crypto::RootKey::from_seed_for_tests(hive_crypto::random_bytes());
        let a_key = hive_crypto::DeviceKey::generate();
        let a_id: hive_proto::DeviceId = "admin-a".parse().unwrap();
        let a_chain = issue_badge(
            IssuerKey::Root(&root),
            BadgeBody {
                v: 1,
                device_id: a_id.clone(),
                name: "admin-a".into(),
                role: Role::A,
                manager: None,
                holder: HolderKind::Agent,
                pubkey: a_key.public(),
                enc_pubkey: None,
                issuer: Issuer::Root,
                issued_at: crate::now() - 60,
                valid_until: crate::now() + default_validity_secs(Role::A),
                serial: hive_crypto::new_serial(),
            },
        )
        .unwrap();

        let b = Agent::open(crate::config::AgentConfig {
            state_dir: Some(dir.join("b")),
            ..Default::default()
        })
        .unwrap();
        let mut b_id_obj = crate::identity::Identity::create(
            &b.paths,
            "manager-b".parse().unwrap(),
            "manager-b".into(),
        )
        .unwrap();
        b_id_obj.root = Some(root.public());
        let b_chain = issue_badge(
            IssuerKey::Device {
                key: &a_key,
                chain: &a_chain,
            },
            BadgeBody {
                v: 1,
                device_id: b_id_obj.device_id.clone(),
                name: "manager-b".into(),
                role: Role::B,
                manager: None,
                holder: HolderKind::Agent,
                pubkey: b_id_obj.key.public(),
                enc_pubkey: Some(b_id_obj.enc.public()),
                issuer: Issuer::Device(a_id),
                issued_at: crate::now() - 60,
                valid_until: crate::now() + default_validity_secs(Role::B),
                serial: hive_crypto::new_serial(),
            },
        )
        .unwrap();
        b_id_obj
            .install_chain(b_chain.clone(), &Default::default(), crate::now())
            .unwrap();
        b.set_identity(b_id_obj.clone());
        b.apply_networks(
            b_id_obj.device_id.as_str(),
            Some(vec![crate::lifecycle_tests::main_road(1)]),
        )
        .await
        .unwrap();

        let mut cs = Vec::new();
        for name in ["c-one", "c-two"] {
            let code = crate::lines::add(&b, name).await.unwrap();
            let inv: CInviteCode = decode_code(C_INVITE_CODE_PREFIX, &code).unwrap();
            let c_key = hive_crypto::DeviceKey::generate();
            let c_enc = hive_crypto::EncKey::generate();
            let c_chain = issue_badge(
                IssuerKey::Device {
                    key: &b_id_obj.key,
                    chain: &b_chain,
                },
                BadgeBody {
                    v: 1,
                    device_id: inv.device_id.clone(),
                    name: name.into(),
                    role: Role::C,
                    manager: Some(b_id_obj.device_id.clone()),
                    holder: HolderKind::Agent,
                    pubkey: c_key.public(),
                    enc_pubkey: Some(c_enc.public()),
                    issuer: Issuer::Device(b_id_obj.device_id.clone()),
                    issued_at: crate::now() - 60,
                    valid_until: crate::now() + default_validity_secs(Role::C),
                    serial: hive_crypto::new_serial(),
                },
            )
            .unwrap();
            let commit =
                crate::lines::commit_badge(&b, &inv.invite_id, &inv.device_id, &c_chain).unwrap();
            assert_eq!(commit, crate::lines::Commit::Saved);
            cs.push((inv.device_id, c_chain));
        }
        let (c1, c1_chain) = cs.remove(0);
        let (c2, c2_chain) = cs.remove(0);
        (b, a_key, a_chain, c1, c1_chain, c2, c2_chain)
    }

    #[cfg(feature = "manage")]
    fn revoke_notice(
        a_key: &hive_crypto::DeviceKey,
        a_chain: &hive_proto::badge::BadgeChain,
        target: &hive_proto::badge::BadgeChain,
    ) -> hive_proto::revocation::RevocationNotice {
        let leaf = target.leaf().unwrap().decode_unverified().unwrap();
        let a_id = a_chain
            .leaf()
            .unwrap()
            .decode_unverified()
            .unwrap()
            .device_id;
        let rev = hive_proto::revocation::Revocation {
            v: 1,
            id: hive_crypto::new_nonce(),
            target_device: leaf.device_id,
            target_pubkey: leaf.pubkey,
            target_role: leaf.role,
            target_manager: leaf.manager,
            reason: "revoked by A".into(),
            issuer: hive_proto::badge::Issuer::Device(a_id),
            issued_at: crate::now(),
        };
        hive_proto::revocation::RevocationNotice {
            revocation: a_key.sign(&rev),
            issuer_chain: a_chain.clone(),
        }
    }

    #[cfg(feature = "manage")]
    #[tokio::test]
    async fn revocation_removes_only_revoked_c_line_and_re_reports() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let (b, a_key, a_chain, c1, c1_chain, c2, _c2_chain) =
            setup_b_with_two_cs(dir.path()).await;
        let (tx, mut rx) = mpsc::channel(16);
        b.desk.set_tx(Some(tx.clone()));

        // An unrelated revocation must not restart the road or touch B's lines.
        let other_key = hive_crypto::DeviceKey::generate();
        let a_id = a_chain
            .leaf()
            .unwrap()
            .decode_unverified()
            .unwrap()
            .device_id;
        let other_chain = hive_crypto::issue::issue_badge(
            hive_crypto::issue::IssuerKey::Device {
                key: &a_key,
                chain: &a_chain,
            },
            hive_proto::badge::BadgeBody {
                v: 1,
                device_id: "other-b".parse().unwrap(),
                name: "other-b".into(),
                role: hive_proto::ids::Role::B,
                manager: None,
                holder: hive_proto::badge::HolderKind::Agent,
                pubkey: other_key.public(),
                enc_pubkey: None,
                issuer: hive_proto::badge::Issuer::Device(a_id),
                issued_at: crate::now() - 60,
                valid_until: crate::now() + 86400,
                serial: hive_crypto::new_serial(),
            },
        )
        .unwrap();
        let applies_before = b.road.applies.load(Ordering::Relaxed);
        handle_frame(
            b.clone(),
            tx.clone(),
            ServerFrame::Revocations {
                revocations: vec![revoke_notice(&a_key, &a_chain, &other_chain)],
                restores: vec![],
            },
        )
        .await;
        assert_eq!(b.road.applies.load(Ordering::Relaxed), applies_before);
        assert_eq!(crate::lines::list(&b).len(), 2);
        assert!(rx.try_recv().is_err());

        // Revoking c1 removes c1's line, keeps c2, updates the road, and re-reports without c1.
        handle_frame(
            b.clone(),
            tx,
            ServerFrame::Revocations {
                revocations: vec![revoke_notice(&a_key, &a_chain, &c1_chain)],
                restores: vec![],
            },
        )
        .await;
        let remaining: Vec<_> = crate::lines::list(&b).into_iter().map(|l| l.c).collect();
        assert_eq!(remaining, vec![c2.clone()]);
        let road_ids: Vec<_> = b.road.assignments().into_iter().map(|a| a.id).collect();
        assert!(!road_ids.contains(&format!("cline:{c1}")), "{road_ids:?}");
        assert!(road_ids.contains(&format!("cline:{c2}")), "{road_ids:?}");
        assert!(road_ids.contains(&"main".to_string()), "{road_ids:?}");
        assert_eq!(b.road.applies.load(Ordering::Relaxed), applies_before + 1);

        let frames: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert!(
            !frames
                .iter()
                .any(|f| matches!(f, DeviceFrame::PublishRevocation { .. })),
            "must not re-send revocation: {frames:?}"
        );
        let reported: Vec<_> = frames
            .iter()
            .filter_map(|f| match f {
                DeviceFrame::ReportCLines { lines } => Some(lines),
                _ => None,
            })
            .collect();
        assert_eq!(reported.len(), 1, "{frames:?}");
        let reported_ids: Vec<_> = reported[0].iter().map(|l| l.c.clone()).collect();
        assert_eq!(reported_ids, vec![c2]);
        b.road.stop().await;
    }

    #[cfg(feature = "manage")]
    #[tokio::test]
    async fn reconnect_cleans_up_already_stored_revoked_c_line() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let (b, a_key, a_chain, c1, c1_chain, c2, _c2_chain) =
            setup_b_with_two_cs(dir.path()).await;
        let notice = revoke_notice(&a_key, &a_chain, &c1_chain);

        // Simulate the pre-fix state: revocation is already stored, yet c1's line is still active.
        let root = b.identity().unwrap().root.unwrap();
        assert!(
            b.revocations
                .write()
                .unwrap()
                .add_notice(&notice, &root, crate::now())
                .unwrap()
        );
        b.save_revocations();
        assert_eq!(crate::lines::list(&b).len(), 2);

        let b_id = b.identity().unwrap().device_id;
        let welcome = ServerFrame::Welcome {
            device_id: b_id.clone(),
            server_time: crate::now(),
            assignments: vec![crate::lifecycle_tests::main_road(2)],
            directory: vec![],
            revocations: vec![notice],
            restores: vec![],
        };
        apply_welcome(&b, b_id.as_str(), welcome).await.unwrap();

        let (tx, mut rx) = mpsc::channel(16);
        b.desk.set_tx(Some(tx));
        crate::lines::refresh(&b);

        let remaining: Vec<_> = crate::lines::list(&b).into_iter().map(|l| l.c).collect();
        assert_eq!(remaining, vec![c2.clone()]);
        let road_ids: Vec<_> = b.road.assignments().into_iter().map(|a| a.id).collect();
        assert!(!road_ids.contains(&format!("cline:{c1}")), "{road_ids:?}");
        assert!(road_ids.contains(&format!("cline:{c2}")), "{road_ids:?}");
        let Some(DeviceFrame::ReportCLines { lines }) = rx.try_recv().ok() else {
            panic!("expected ReportCLines");
        };
        let reported_ids: Vec<_> = lines.into_iter().map(|l| l.c).collect();
        assert_eq!(reported_ids, vec![c2]);
        assert!(rx.try_recv().is_err());
        b.road.stop().await;
    }

    #[test]
    fn reach_signature_notices_probe_driven_unreachable_and_recovery() {
        use hive_proto::DeviceId;
        use hive_proto::heartbeat::{NetStatus, PeerLink, RoadMode, RoadStatus};
        use hive_proto::net::PathKind;

        let peer = DeviceId::parse("b2-0002").unwrap();
        let raw_road = |store: &crate::probe::ProbeStore| {
            let mut main = NetStatus {
                id: "main".into(),
                running: true,
                ipv4: Some("10.88.0.1".into()),
                peers: vec![PeerLink {
                    device: Some(peer.clone()),
                    ipv4: Some("10.88.0.2".into()),
                    path: PathKind::PublicRelay {
                        node: "r1".into(),
                        uri: Some("tcp://r1.example:11010".into()),
                    },
                    latency_ms: Some(200),
                    loss_pct: None,
                }],
                nodes: vec![],
                relays: vec!["r1".into()],
                generation: Some(1),
            };
            store.update_and_apply(&mut main);
            RoadStatus {
                mode: RoadMode::Tun,
                et_version: None,
                networks: vec![main],
                open_ports: Default::default(),
                desk_only: false,
            }
        };

        let store = crate::probe::ProbeStore::new();
        let initial = reach_signature(&raw_road(&store));
        assert!(initial.contains("main>b2-0002"));

        // First failure does not change reachability.
        let epoch = store.epoch();
        assert!(!store.record(epoch, peer.clone(), None));
        assert_eq!(reach_signature(&raw_road(&store)), initial);

        // Second consecutive failure removes the peer from reach_signature.
        assert!(store.record(epoch, peer.clone(), None));
        let down = reach_signature(&raw_road(&store));
        assert_ne!(down, initial);
        assert!(!down.contains("main>b2-0002"));

        // Subsequent success restores reachability in reach_signature.
        assert!(store.record(epoch, peer.clone(), Some(38)));
        assert_eq!(reach_signature(&raw_road(&store)), initial);
    }
}
