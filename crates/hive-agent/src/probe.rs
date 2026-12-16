//! Active TCP reachability probes for non-direct main-network peers (D-26).
//!
//! Some public relays introduce peers without forwarding their data, leaving EasyTier's
//! route table believing the peer is reachable so the standby fallback relay never opens.
//! Every [`PROBE_INTERVAL`] while the road runs, this module opens a real TCP connection to
//! each non-`Direct`, non-`Unreachable` main-net peer's agent port and closes it at once:
//! - Two consecutive failures override the reported path to `PathKind::Unreachable` until a
//!   probe succeeds (a single failure is ignored to avoid transient jitter).
//! - A successful probe replaces EasyTier's estimated relay latency with the measured TCP
//!   connect time.
//! - Probes run in the background (never blocking heartbeats) with concurrency capped at
//!   [`PROBE_CONCURRENCY`], and only affect reported status — never envelope routing.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use futures::StreamExt;
use hive_proto::DeviceId;
use hive_proto::heartbeat::NetStatus;
use hive_proto::net::PathKind;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;

use crate::agent::Agent;

/// How often non-direct main-net peers are probed.
pub const PROBE_INTERVAL: Duration = Duration::from_secs(60);
/// Per-peer TCP connect timeout.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum simultaneous TCP probes.
pub const PROBE_CONCURRENCY: usize = 4;
/// Consecutive probe failures required before reporting a peer as `Unreachable`.
const FAILURES_TO_UNREACHABLE: u8 = 2;

/// One peer to probe over the main road.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeTarget {
    pub device: DeviceId,
    pub ip: Ipv4Addr,
    pub port: u16,
}

/// How to open a TCP connection over the road.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialMode {
    /// TUN mode: dial the peer's virtual IPv4 address directly.
    Direct,
    /// No-TUN mode: dial through EasyTier's local SOCKS5 proxy.
    Socks5 { base_port: u16 },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PeerProbe {
    failures: u8,
    latency_ms: Option<u32>,
}

impl PeerProbe {
    fn is_unreachable(self) -> bool {
        self.failures >= FAILURES_TO_UNREACHABLE
    }
}

#[derive(Default)]
struct Inner {
    epoch: u64,
    peers: HashMap<DeviceId, PeerProbe>,
    /// Latest raw `main` network status (before probe overlay), updated by `Road::status`.
    raw_main: Option<NetStatus>,
}

/// Shared probe results and change notifier, owned by [`crate::road::Road`].
#[derive(Default)]
pub struct ProbeStore {
    inner: RwLock<Inner>,
    changed: Notify,
}

impl ProbeStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Monotonic generation bumped on every [`Self::clear`]; discards stale in-flight probes.
    pub fn epoch(&self) -> u64 {
        self.inner.read().unwrap().epoch
    }

    /// Snapshot of the latest raw `main` network status (before probe overrides).
    pub fn raw_main(&self) -> Option<NetStatus> {
        self.inner.read().unwrap().raw_main.clone()
    }

    /// Wait until a probe changes whether any peer is reported as `Unreachable`.
    pub async fn notified(&self) {
        self.changed.notified().await;
    }

    /// Drop all probe state (called when the road stops or reloads with new config).
    pub fn clear(&self) {
        let had_unreachable = {
            let mut g = self.inner.write().unwrap();
            g.epoch = g.epoch.wrapping_add(1);
            let had = g.peers.values().any(|p| p.is_unreachable());
            g.peers.clear();
            g.raw_main = None;
            had
        };
        if had_unreachable {
            self.changed.notify_one();
        }
    }

    /// Record one probe outcome (`Some(ms)` on connect, `None` on failure/timeout).
    /// Returns `true` when the peer's reported reachability changed.
    pub fn record(&self, epoch: u64, device: DeviceId, result: Option<u32>) -> bool {
        let transitioned = {
            let mut g = self.inner.write().unwrap();
            if g.epoch != epoch {
                return false;
            }
            let entry = g.peers.entry(device).or_default();
            let was_unreachable = entry.is_unreachable();
            match result {
                Some(ms) => {
                    entry.failures = 0;
                    entry.latency_ms = Some(ms);
                }
                None => {
                    entry.failures = entry.failures.saturating_add(1);
                    entry.latency_ms = None;
                }
            }
            was_unreachable != entry.is_unreachable()
        };
        if transitioned {
            self.changed.notify_one();
        }
        transitioned
    }

    /// Save EasyTier's raw `main` status (for the next probe cycle) and overlay cached
    /// probe outcomes onto it. Never modifies `Direct` or already-`Unreachable` peers, nor
    /// non-main networks.
    pub fn update_and_apply(&self, net: &mut NetStatus) {
        if net.id != "main" {
            return;
        }
        let mut g = self.inner.write().unwrap();
        if !net.running {
            g.raw_main = None;
            return;
        }
        g.raw_main = Some(net.clone());

        // Drop stale state for peers that went Direct, became Unreachable in EasyTier,
        // or disappeared from the route table.
        let active: HashSet<&DeviceId> = net
            .peers
            .iter()
            .filter(|p| !matches!(p.path, PathKind::Direct | PathKind::Unreachable))
            .filter_map(|p| p.device.as_ref())
            .collect();
        g.peers.retain(|id, _| active.contains(id));

        for p in &mut net.peers {
            if matches!(p.path, PathKind::Direct | PathKind::Unreachable) {
                continue;
            }
            let Some(id) = p.device.as_ref() else {
                continue;
            };
            let Some(state) = g.peers.get(id) else {
                continue;
            };
            if state.is_unreachable() {
                p.path = PathKind::Unreachable;
                p.latency_ms = None;
            } else if let Some(ms) = state.latency_ms {
                p.latency_ms = Some(ms);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.inner.read().unwrap().peers.is_empty()
    }
}

/// Pick main-net peers whose raw EasyTier path is neither `Direct` nor `Unreachable`.
pub fn select_targets(net: &NetStatus, port_of: impl Fn(&DeviceId) -> u16) -> Vec<ProbeTarget> {
    if net.id != "main" || !net.running {
        return Vec::new();
    }
    net.peers
        .iter()
        .filter(|p| !matches!(p.path, PathKind::Direct | PathKind::Unreachable))
        .filter_map(|p| {
            let device = p.device.clone()?;
            let ip: Ipv4Addr = p.ipv4.as_deref()?.split('/').next()?.parse().ok()?;
            let port = port_of(&device);
            (port > 0).then_some(ProbeTarget { device, ip, port })
        })
        .collect()
}

/// Probe a single target: open TCP, close immediately on connect, return elapsed ms.
pub async fn tcp_probe(target: ProbeTarget, mode: DialMode, timeout: Duration) -> Option<u32> {
    let started = tokio::time::Instant::now();
    let ok = match mode {
        DialMode::Direct => {
            let addr = SocketAddr::V4(SocketAddrV4::new(target.ip, target.port));
            tokio::time::timeout(timeout, TcpStream::connect(addr))
                .await
                .is_ok_and(|r| r.is_ok())
        }
        DialMode::Socks5 { base_port } => {
            let proxy_port = hive_et::config::socks5_port(base_port, &target.ip.to_string());
            tokio::time::timeout(timeout, socks5_connect(proxy_port, target.ip, target.port))
                .await
                .is_ok_and(|r| r.is_ok())
        }
    };
    ok.then(|| started.elapsed().as_millis().min(u128::from(u32::MAX)) as u32)
}

/// RFC 1928 SOCKS5 IPv4 CONNECT with no authentication, matching EasyTier's local proxy.
async fn socks5_connect(proxy_port: u16, ip: Ipv4Addr, port: u16) -> std::io::Result<()> {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy_port)).await?;
    s.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greet = [0u8; 2];
    s.read_exact(&mut greet).await?;
    if greet != [0x05, 0x00] {
        return Err(std::io::Error::other("socks5 auth rejected"));
    }
    let [a, b, c, d] = ip.octets();
    let [p_hi, p_lo] = port.to_be_bytes();
    s.write_all(&[0x05, 0x01, 0x00, 0x01, a, b, c, d, p_hi, p_lo])
        .await?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).await?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(std::io::Error::other("socks5 connect failed"));
    }
    Ok(())
}

/// Run a batch of probes with bounded concurrency, recording results into `store`.
pub async fn probe_batch<F, Fut>(
    store: &ProbeStore,
    targets: Vec<ProbeTarget>,
    concurrency: usize,
    dial: F,
) where
    F: Fn(ProbeTarget) -> Fut + Sync,
    Fut: Future<Output = Option<u32>> + Send,
{
    let epoch = store.epoch();
    let dial = &dial;
    futures::stream::iter(targets)
        .for_each_concurrent(concurrency.max(1), |target| async move {
            let device = target.device.clone();
            let res = dial(target).await;
            store.record(epoch, device, res);
        })
        .await;
}

fn peer_port(agent: &Agent, id: &DeviceId) -> u16 {
    agent
        .directory
        .get(id)
        .map(|e| e.peer_port)
        .filter(|&p| p > 0)
        .unwrap_or(hive_proto::limits::PEER_API_PORT)
}

/// Whether a main-network peer should be TCP-probed on its agent port.
///
/// Only peers present in the device directory whose role is not `X` are probed:
/// - A peer absent from the directory (e.g. a phone running the official EasyTier app, D-27)
///   has no Hive agent listening on the peer port, so a refused TCP connect is normal and must
///   not mark it `Unreachable`.
/// - An owner's computer (`Role::X`) may refuse incoming connections via its own firewall
///   while its road works; it probes the others itself, so a broken way still shows from its side.
pub(crate) fn should_probe_peer(role: Option<hive_proto::Role>) -> bool {
    matches!(role, Some(r) if r != hive_proto::Role::X)
}

/// Background loop: probe non-direct main-net peers every [`PROBE_INTERVAL`].
pub async fn run(agent: Arc<Agent>) {
    let mut tick = tokio::time::interval(PROBE_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Skip the immediate boot tick so EasyTier can settle and establish direct links first.
    tick.tick().await;
    loop {
        tick.tick().await;
        if agent.road.is_stopped() {
            continue;
        }
        let Some(raw_main) = agent.road.probe_raw_main() else {
            continue;
        };
        let mut targets = select_targets(&raw_main, |id| peer_port(&agent, id));
        targets.retain(|t| should_probe_peer(agent.directory.get(&t.device).map(|e| e.role)));
        if targets.is_empty() {
            continue;
        }
        let mode = agent.road.dial_mode();
        probe_batch(&agent.road.probe, targets, PROBE_CONCURRENCY, |t| {
            tcp_probe(t, mode, PROBE_TIMEOUT)
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hive_proto::heartbeat::PeerLink;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    fn dev(s: &str) -> DeviceId {
        DeviceId::parse(s).unwrap()
    }

    fn peer_link(id: &str, ip: &str, path: PathKind, latency_ms: Option<u32>) -> PeerLink {
        PeerLink {
            device: Some(dev(id)),
            ipv4: Some(ip.into()),
            path,
            latency_ms,
            loss_pct: None,
        }
    }

    fn main_status(peers: Vec<PeerLink>) -> NetStatus {
        NetStatus {
            id: "main".into(),
            running: true,
            ipv4: Some("10.88.0.1".into()),
            peers,
            nodes: vec![],
            relays: vec![],
            generation: Some(1),
        }
    }

    #[test]
    fn direct_and_unreachable_peers_are_never_selected_for_probing() {
        let net = main_status(vec![
            peer_link("a1-0001", "10.88.0.2", PathKind::Direct, Some(5)),
            peer_link("b2-0002", "10.88.0.3", PathKind::Unreachable, None),
            peer_link(
                "b3-0003",
                "10.88.0.4",
                PathKind::PublicRelay {
                    node: "r1".into(),
                    uri: Some("tcp://r1.example:11010".into()),
                },
                Some(500),
            ),
            peer_link("x1-0004", "10.88.0.5", PathKind::Fallback, Some(300)),
            peer_link(
                "d1-0005",
                "10.88.0.6",
                PathKind::Member {
                    via: Some(dev("a1-0001")),
                },
                Some(100),
            ),
        ]);
        let targets = select_targets(&net, |_| 7443);
        let ids: Vec<&str> = targets.iter().map(|t| t.device.as_str()).collect();
        assert_eq!(ids, vec!["b3-0003", "x1-0004", "d1-0005"]);

        // Non-main networks are never probed.
        let mut cline = net.clone();
        cline.id = "cline:c1-0001".into();
        assert!(select_targets(&cline, |_| 7443).is_empty());
    }

    #[tokio::test]
    async fn two_failures_mark_unreachable_and_success_recovers_with_measured_latency() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_port = listener.local_addr().unwrap().port();
        // Keep accepting and dropping connections on the listening port.
        let accept_task =
            tokio::spawn(async move { while let Ok((_s, _)) = listener.accept().await {} });
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let store = ProbeStore::new();
        let relay_path = PathKind::PublicRelay {
            node: "r1".into(),
            uri: Some("tcp://r1.example:11010".into()),
        };
        let raw = || {
            main_status(vec![
                peer_link("a1-0001", "127.0.0.1", PathKind::Direct, Some(3)),
                peer_link("b2-0002", "127.0.0.1", relay_path.clone(), Some(999)),
            ])
        };

        // Initial status seeds raw_main without altering anything.
        let mut st = raw();
        store.update_and_apply(&mut st);
        assert_eq!(st.peers[0].path, PathKind::Direct);
        assert_eq!(st.peers[1].path, relay_path);
        assert_eq!(st.peers[1].latency_ms, Some(999));

        // 1st failure: must NOT mark Unreachable yet (avoid transient jitter).
        let targets = select_targets(&store.raw_main().unwrap(), |_| closed_port);
        assert_eq!(targets.len(), 1, "Direct peer must not be probed");
        assert_eq!(targets[0].device, dev("b2-0002"));
        probe_batch(&store, targets, PROBE_CONCURRENCY, |t| {
            tcp_probe(t, DialMode::Direct, Duration::from_millis(400))
        })
        .await;
        let mut st = raw();
        store.update_and_apply(&mut st);
        assert_eq!(
            st.peers[1].path, relay_path,
            "first failure alone must not mark Unreachable"
        );

        // 2nd consecutive failure: becomes Unreachable and notifies waiters.
        let notified = store.notified();
        tokio::pin!(notified);
        let targets = select_targets(&store.raw_main().unwrap(), |_| closed_port);
        probe_batch(&store, targets, PROBE_CONCURRENCY, |t| {
            tcp_probe(t, DialMode::Direct, Duration::from_millis(400))
        })
        .await;
        tokio::time::timeout(Duration::from_millis(100), &mut notified)
            .await
            .expect("transition to Unreachable should wake heartbeat loop");
        let mut st = raw();
        store.update_and_apply(&mut st);
        assert_eq!(st.peers[0].path, PathKind::Direct);
        assert_eq!(st.peers[1].path, PathKind::Unreachable);
        assert_eq!(st.peers[1].latency_ms, None);

        // Even while reported as Unreachable, raw_main still keeps the relay path so the
        // next cycle probes it again and can detect recovery.
        let notified = store.notified();
        tokio::pin!(notified);
        let targets = select_targets(&store.raw_main().unwrap(), |_| open_port);
        assert_eq!(targets.len(), 1);
        probe_batch(&store, targets, PROBE_CONCURRENCY, |t| {
            tcp_probe(t, DialMode::Direct, Duration::from_secs(2))
        })
        .await;
        tokio::time::timeout(Duration::from_millis(100), &mut notified)
            .await
            .expect("recovery from Unreachable should wake heartbeat loop");
        let mut st = raw();
        store.update_and_apply(&mut st);
        assert_eq!(st.peers[1].path, relay_path);
        assert!(
            st.peers[1].latency_ms.is_some_and(|ms| ms < 500),
            "should report measured localhost TCP latency, not EasyTier's 999 ms estimate: {:?}",
            st.peers[1].latency_ms
        );

        accept_task.abort();
    }

    #[tokio::test]
    async fn concurrency_is_capped_at_four() {
        let store = ProbeStore::new();
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        let targets: Vec<ProbeTarget> = (1..=10)
            .map(|i| ProbeTarget {
                device: dev(&format!("b{i}-0001")),
                ip: Ipv4Addr::LOCALHOST,
                port: 7443,
            })
            .collect();

        probe_batch(&store, targets, PROBE_CONCURRENCY, |_t| {
            let in_flight = in_flight.clone();
            let max_seen = max_seen.clone();
            async move {
                let cur = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                max_seen.fetch_max(cur, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(25)).await;
                in_flight.fetch_sub(1, Ordering::SeqCst);
                Some(25)
            }
        })
        .await;

        let peak = max_seen.load(Ordering::SeqCst);
        assert!(
            (2..=PROBE_CONCURRENCY).contains(&peak),
            "expected bounded concurrency (2..={PROBE_CONCURRENCY}), saw {peak}"
        );
    }

    #[tokio::test]
    async fn slow_or_stalling_probe_does_not_stall_heartbeat_and_clear_discards_inflight() {
        // Fake SOCKS5 proxy that accepts TCP and stalls forever (never replies), so the
        // real TCP probe hits its timeout deterministically on every OS.
        let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = stall_listener.local_addr().unwrap().port();
        // `socks5_port(base, "10.88.0.9")` = `base + 3`.
        let base_port = proxy_port - 3;
        let stall_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = stall_listener.accept().await {
                held.push(s);
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let [agent, _] = crate::agent::test_pair(dir.path());
        let target = ProbeTarget {
            device: dev("b2-0002"),
            ip: Ipv4Addr::new(10, 88, 0, 9),
            port: 7443,
        };

        // Start a real stalling probe in the background (1.5 s timeout).
        let probe_agent = agent.clone();
        let probe_handle = tokio::spawn(async move {
            probe_batch(
                &probe_agent.road.probe,
                vec![target],
                PROBE_CONCURRENCY,
                |t| {
                    tcp_probe(
                        t,
                        DialMode::Socks5 { base_port },
                        Duration::from_millis(1500),
                    )
                },
            )
            .await;
        });

        // Give the probe time to connect to the stalling socket, then collect a heartbeat.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let started = tokio::time::Instant::now();
        let hb = agent.heartbeat(Default::default()).await;
        assert!(hb.is_some());
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "heartbeat took {:?} while a probe was stalling",
            started.elapsed()
        );

        // Clearing the probe store mid-flight must discard the stale result once it times out.
        agent.road.probe.clear();
        probe_handle.await.unwrap();
        assert!(
            agent.road.probe.is_empty(),
            "in-flight probe from before clear() must be discarded"
        );
        stall_task.abort();
    }

    #[tokio::test]
    async fn socks5_probe_succeeds_and_fails_cleanly() {
        // Minimal mock SOCKS5 server: replies 0x00 for port 7443, 0x05 (refused) otherwise.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();
        let base_port = proxy_port - 3;
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut greet = [0u8; 3];
                    if s.read_exact(&mut greet).await.is_err() {
                        return;
                    }
                    let _ = s.write_all(&[0x05, 0x00]).await;
                    let mut req = [0u8; 10];
                    if s.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    let dst_port = u16::from_be_bytes([req[8], req[9]]);
                    let rep = if dst_port == 7443 { 0x00 } else { 0x05 };
                    let _ = s
                        .write_all(&[0x05, rep, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                        .await;
                });
            }
        });

        let ok = tcp_probe(
            ProbeTarget {
                device: dev("b2-0002"),
                ip: Ipv4Addr::new(10, 88, 0, 2),
                port: 7443,
            },
            DialMode::Socks5 { base_port },
            Duration::from_secs(2),
        )
        .await;
        assert!(ok.is_some());

        let fail = tcp_probe(
            ProbeTarget {
                device: dev("b2-0002"),
                ip: Ipv4Addr::new(10, 88, 0, 2),
                port: 9999,
            },
            DialMode::Socks5 { base_port },
            Duration::from_secs(2),
        )
        .await;
        assert!(fail.is_none());

        srv.abort();
    }

    #[test]
    fn only_known_non_owner_peers_are_probed() {
        use hive_proto::Role;

        assert!(!should_probe_peer(None));
        assert!(!should_probe_peer(Some(Role::X)));
        for role in [Role::A, Role::B, Role::C, Role::D, Role::S] {
            assert!(should_probe_peer(Some(role)), "should probe {role:?}");
        }
    }
}
