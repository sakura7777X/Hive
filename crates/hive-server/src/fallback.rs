//! The standby relay switch (plan §7.3; decision D-07, revised 2026-12-14).
//!
//! The VPS runs two EasyTier nodes: its main node (always on; introduces devices to each
//! other but never carries their data) and the standby relay, which this controller turns
//! on and off by giving the S device a second assignment. Every member already lists the
//! standby relay's address, so starting it is the whole switch: nobody restarts.
//!
//! - **On**: two online devices of the main network cannot reach each other for
//!   `FALLBACK_ON_AFTER_SECS`, or a B cannot reach its recently seen C for
//!   `FALLBACK_LINE_ON_AFTER_SECS`. This covers "the public relays are all down" and the
//!   messier "A reaches relay 1, B only reaches relay 2" alike. A connected phone (D-27) that
//!   one of the owner's computers cannot reach counts like a device.
//! - **Off**: after `wait` (10 min, doubled after each failed try, at most 4 h), and only
//!   when nothing is unreachable and the reports say every pair would still be connected
//!   without the standby relay ([`holds_without_relay`]). If anything becomes unreachable
//!   within `FALLBACK_PROBE_WINDOW_SECS` of switching off, it goes straight back on.

use crate::{
    db::{get, put},
    now,
    roster::{self, Device},
    state::Ctx,
};
use anyhow::Result;
use hive_et::config::RELAY_HOSTNAME;
use hive_proto::{
    DeviceId, Role,
    audit::AuditKind,
    envelope::FallbackMode,
    heartbeat::{NetStatus, PeerLink, RoadMode},
    limits::{
        FALLBACK_LINE_ON_AFTER_SECS, FALLBACK_LINE_RECENT_SECS, FALLBACK_OFF_PROBE_FIRST_SECS,
        FALLBACK_OFF_PROBE_MAX_SECS, FALLBACK_ON_AFTER_SECS, FALLBACK_PROBE_WINDOW_SECS,
        FALLBACK_RESTART_GRACE_SECS, GREEN_WITHIN_SECS,
    },
    net::{FallbackState, PathKind},
    ws::NotifyLevel,
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

#[derive(Serialize, Deserialize)]
pub struct Controller {
    pub state: FallbackState,
    /// Unreachable pair → when it was first seen unreachable.
    missing: BTreeMap<String, i64>,
    /// When we last switched off by ourselves (the probe window is open).
    probe: Option<i64>,
    /// How long to stay on before the next try at switching off.
    wait: i64,
}
impl Default for Controller {
    fn default() -> Self {
        Self {
            state: FallbackState {
                enabled: false,
                mode: FallbackMode::Auto,
                since: None,
                reason: None,
            },
            missing: BTreeMap::new(),
            probe: None,
            wait: FALLBACK_OFF_PROBE_FIRST_SECS,
        }
    }
}

/// What the latest reports say.
#[derive(Debug, Default)]
pub struct Observation {
    /// Unreachable pair → (seconds it must stay so before it counts, words for the owner).
    pub unreachable: BTreeMap<String, (i64, String)>,
    /// Would every pair still be connected without the standby relay?
    pub holds_without_relay: bool,
}

impl Controller {
    /// When it next tries to switch off by itself.
    pub fn retry_at(&self) -> Option<i64> {
        (self.state.enabled && self.state.mode == FallbackMode::Auto)
            .then(|| self.state.since.unwrap_or_default() + self.wait)
    }

    /// The owner asks for "automatic" while it is on already: try to do without it now. If
    /// anybody loses the others, the probe window switches it straight back on.
    fn try_now(&mut self, t: i64) {
        self.state.enabled = false;
        self.state.since = Some(t);
        self.state.reason = Some("Probe".into());
        self.probe = Some(t);
        self.missing.clear();
    }

    fn step(&mut self, t: i64, obs: &Observation, mode: FallbackMode) {
        if mode != self.state.mode {
            *self = Self::default();
            self.state.mode = mode;
        }
        let s = &mut self.state;
        if mode != FallbackMode::Auto {
            s.enabled = mode == FallbackMode::ForceOn;
            s.since.get_or_insert(t);
            s.reason = Some("Manual".into());
            return;
        }
        self.missing
            .retain(|pair, _| obs.unreachable.contains_key(pair));
        for pair in obs.unreachable.keys() {
            self.missing.entry(pair.clone()).or_insert(t);
        }
        if s.enabled {
            if t - s.since.unwrap_or(t) >= self.wait
                && obs.unreachable.is_empty()
                && obs.holds_without_relay
            {
                self.try_now(t);
            }
            return;
        }
        if self
            .probe
            .is_some_and(|start| t - start > FALLBACK_PROBE_WINDOW_SECS)
        {
            // Switching off worked.
            self.probe = None;
            self.wait = FALLBACK_OFF_PROBE_FIRST_SECS;
            s.reason = None;
        }
        let probing = self.probe.is_some();
        let due = self.missing.iter().find(|(pair, start)| {
            probing
                || obs
                    .unreachable
                    .get(*pair)
                    .is_some_and(|(after, _)| t - **start >= *after)
        });
        if let Some((pair, _)) = due {
            let reason = obs
                .unreachable
                .get(pair)
                .map_or_else(|| pair.clone(), |(_, words)| words.clone());
            if self.probe.take().is_some() {
                self.wait = (self.wait * 2).min(FALLBACK_OFF_PROBE_MAX_SECS);
            }
            s.enabled = true;
            s.since = Some(t);
            s.reason = Some(reason);
        }
    }
}

pub fn load(db: &Connection) -> Result<Controller> {
    Ok(get(db, "system", "fallback")?.unwrap_or_default())
}

// ---------------------------------------------------------------- what the reports say

pub(crate) fn net<'a>(d: &'a Device, id: &str) -> Option<&'a NetStatus> {
    let hb = d.hb.as_ref()?;
    if hb.road.mode == RoadMode::Stopped {
        return None;
    }
    hb.road.networks.iter().find(|n| n.id == id && n.running)
}

/// What `a` reports about its way to `b`, the best entry first.
pub(crate) fn peer<'a>(a: &'a Device, b: &Device, net_id: &str) -> Option<&'a PeerLink> {
    net(a, net_id)?
        .peers
        .iter()
        .filter(|p| {
            p.device.as_ref() == Some(b.id())
                || (p.device.is_none() && p.ipv4.is_some() && p.ipv4 == b.ip())
        })
        .min_by_key(|p| crate::network::rank(&p.path))
}

/// Does `a` report a working path (any kind, the standby relay included) to `b`?
fn reaches(a: &Device, b: &Device, net_id: &str) -> bool {
    peer(a, b, net_id).is_some_and(|p| p.path != PathKind::Unreachable)
}

/// The best way `a` reports to the phone `id`. It is only known by what others report.
fn way_to_phone<'a>(a: &'a Device, id: &DeviceId) -> Option<&'a PathKind> {
    net(a, "main")?
        .peers
        .iter()
        .filter(|p| p.device.as_ref() == Some(id))
        .map(|p| &p.path)
        .min_by_key(|p| crate::network::rank(p))
}

/// Is this phone connected to the road? The VPS decides: every phone lists its main node
/// first, and the others can keep a route to a phone that has left.
pub fn phone_is_on(id: &DeviceId, online: &[&Device]) -> bool {
    online
        .iter()
        .any(|d| d.badge.role == Role::S && way_to_phone(d, id) == Some(&PathKind::Direct))
}

/// One device as the connectivity check sees it.
#[derive(Debug)]
pub struct Node {
    pub id: String,
    /// May pass other members' traffic on (A, B, D: their road credentials allow it).
    pub bridge: bool,
    /// Relays it hangs on, our standby relay left out.
    pub relays: Vec<String>,
    /// Devices it has a direct connection with.
    pub direct: Vec<String>,
}

impl Node {
    fn of(d: &Device, net_id: &str) -> Self {
        let n = net(d, net_id);
        Self {
            id: d.id().to_string(),
            bridge: matches!(d.badge.role, Role::A | Role::B | Role::D),
            relays: n
                .map(|n| {
                    n.relays
                        .iter()
                        .filter(|r| *r != RELAY_HOSTNAME)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default(),
            direct: n
                .map(|n| {
                    n.peers
                        .iter()
                        .filter(|p| p.path == PathKind::Direct)
                        .filter_map(|p| p.device.as_ref().map(|d| d.to_string()))
                        .collect()
                })
                .unwrap_or_default(),
        }
    }
}

impl Node {
    /// A phone, pieced together from the ways the devices have to it.
    fn of_phone(id: &DeviceId, online: &[&Device]) -> Self {
        let (mut relays, mut direct) = (vec![], vec![]);
        for d in online {
            match way_to_phone(d, id) {
                Some(PathKind::Direct) => direct.push(d.id().to_string()),
                Some(PathKind::Member { via: Some(via) }) => direct.push(via.to_string()),
                Some(PathKind::PublicRelay { node, .. }) => relays.push(node.clone()),
                _ => {}
            }
        }
        Self {
            id: id.to_string(),
            bridge: false,
            relays,
            direct,
        }
    }
}

/// Would every pair of `nodes` still be connected if the standby relay went away?
pub fn holds_without_relay(nodes: &[Node]) -> bool {
    nodes.iter().all(|start| {
        let seen = reached_from(nodes, &start.id);
        nodes.iter().all(|n| seen.contains(&format!("d:{}", n.id)))
    })
}

/// What `start` still reaches without the standby relay.
///
/// Nodes are devices (`d:`) and the public relays they report (`r:`); traffic may pass
/// through a public relay or a bridging device, never through anything else (an X does not
/// relay; the VPS's main node never carries data). It is an estimate from the reports — a
/// public relay can accept us and still drop our data — which is why switching off is a probe.
fn reached_from(nodes: &[Node], start: &str) -> HashSet<String> {
    let mut adj: HashMap<String, HashSet<String>> = HashMap::new();
    let mut link = |a: String, b: String| {
        adj.entry(a.clone()).or_default().insert(b.clone());
        adj.entry(b).or_default().insert(a);
    };
    let known: HashSet<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
    for n in nodes {
        for r in &n.relays {
            link(format!("d:{}", n.id), format!("r:{r}"));
        }
        for d in n.direct.iter().filter(|d| known.contains(d.as_str())) {
            link(format!("d:{}", n.id), format!("d:{d}"));
        }
    }
    let bridges: HashSet<String> = nodes
        .iter()
        .filter(|n| n.bridge)
        .map(|n| format!("d:{}", n.id))
        .collect();
    let from = format!("d:{start}");
    let mut seen = HashSet::from([from.clone()]);
    let mut queue = VecDeque::from([from.clone()]);
    while let Some(at) = queue.pop_front() {
        let passable = at == from || at.starts_with("r:") || bridges.contains(&at);
        if !passable {
            continue;
        }
        for next in adj.get(&at).into_iter().flatten() {
            if seen.insert(next.clone()) {
                queue.push_back(next.clone());
            }
        }
    }
    seen
}

pub(crate) fn observe(ctx: &Ctx, t: i64) -> Result<Observation> {
    if crate::rekey::settling(ctx.db, t)? {
        return Ok(Observation::default());
    }
    let devices = Device::all(ctx.db)?;
    let live = ctx.app.live.lock().unwrap();
    let online: Vec<&Device> = devices
        .iter()
        .filter(|d| {
            d.main()
                && !d.revoked
                && live.contains_key(d.id())
                && d.seen.is_some_and(|s| t - s <= GREEN_WITHIN_SECS)
                // A device whose own road is stopped or broken is not a relay problem.
                && net(d, "main").is_some()
        })
        .collect();
    drop(live);
    let name = |d: &Device| d.meta.name.clone();
    let mut obs = Observation::default();
    for (i, a) in online.iter().enumerate() {
        for b in &online[i + 1..] {
            // Either side not reaching the other is enough: a device can still list a
            // leftover route to someone who can no longer reach it (lab, bug 4).
            if !(reaches(a, b, "main") && reaches(b, a, "main")) {
                obs.unreachable.insert(
                    format!("{} ↔ {}", a.id(), b.id()),
                    (
                        FALLBACK_ON_AFTER_SECS,
                        format!("{} 和 {} 互相连不上", name(a), name(b)),
                    ),
                );
            }
        }
    }
    let mut lines_hold = true;
    for c in devices.iter().filter(|d| {
        d.badge.role == Role::C
            && !d.revoked
            && d.seen.is_some_and(|s| t - s <= FALLBACK_LINE_RECENT_SECS)
    }) {
        let Some(b) = c
            .badge
            .manager
            .as_ref()
            .and_then(|m| online.iter().find(|d| d.id() == m))
        else {
            continue;
        };
        let line = format!("cline:{}", c.id());
        if net(b, &line).is_none() {
            continue;
        }
        if !reaches(b, c, &line) {
            obs.unreachable.insert(
                format!("{} ↔ {}", b.id(), c.id()),
                (
                    FALLBACK_LINE_ON_AFTER_SECS,
                    format!("{} 连不上它的 {}", name(b), name(c)),
                ),
            );
        }
        let (mut nb, mut nc) = (Node::of(b, &line), Node::of(c, &line));
        // On a private line only B and C exist, and both may meet at a public relay.
        nb.bridge = false;
        nc.bridge = false;
        lines_hold &= holds_without_relay(&[nb, nc]);
    }
    let mut main: Vec<Node> = online.iter().map(|d| Node::of(d, "main")).collect();
    let devices_hold = holds_without_relay(&main);
    // Phones only matter to the owner's computers; they need not reach everybody.
    let mut phones_hold = true;
    let computers = || online.iter().filter(|d| d.badge.role == Role::X);
    for p in crate::phone::list(ctx.db)? {
        if !phone_is_on(&p.id, &online) {
            continue;
        }
        for x in computers() {
            if way_to_phone(x, &p.id).is_none_or(|w| *w == PathKind::Unreachable) {
                obs.unreachable.insert(
                    format!("{} ↔ {}", x.id(), p.id),
                    (
                        FALLBACK_ON_AFTER_SECS,
                        format!("{} 和手机 {} 互相连不上", name(x), p.name),
                    ),
                );
            }
        }
        main.push(Node::of_phone(&p.id, &online));
        let seen = reached_from(&main, p.id.as_str());
        phones_hold &= computers().all(|x| seen.contains(&format!("d:{}", x.id())));
        main.pop();
    }
    // Right after a desk restart nobody has reported yet: no reports is no evidence that
    // the network holds together (review F-08).
    let settled = t - ctx.app.started_at >= FALLBACK_RESTART_GRACE_SECS;
    obs.holds_without_relay = settled && lines_hold && devices_hold && phones_hold;
    Ok(obs)
}

pub fn tick(ctx: &mut Ctx, request: Option<(&DeviceId, FallbackMode)>) -> Result<()> {
    let t = now();
    let mut c = load(ctx.db)?;
    let old = c.state.clone();
    let obs = observe(ctx, t)?;
    match request {
        Some((_, FallbackMode::Auto)) if c.retry_at().is_some() => c.try_now(t),
        _ => c.step(t, &obs, request.map_or(old.mode, |(_, m)| m)),
    }
    put(ctx.db, "system", "fallback", &c)?;
    if old.enabled != c.state.enabled {
        roster::refresh_vps(ctx)?;
        let title = if c.state.enabled {
            match &c.state.reason {
                Some(r) if r != "Manual" => format!("备用中继已启用：{r}"),
                _ => "备用中继已启用".into(),
            }
        } else {
            "备用中继已关闭".into()
        };
        let key = if c.state.enabled {
            "fallback_on"
        } else {
            "fallback_off"
        };
        ctx.notify(key, &title, None, NotifyLevel::Warning)?;
    }
    if worth_auditing(&old, &c.state, request.is_some()) {
        ctx.audit(
            AuditKind::Fallback,
            request.map(|(id, _)| id),
            None,
            if c.state.enabled {
                "Relay enabled"
            } else {
                "Relay disabled"
            },
        )?;
    }
    Ok(())
}

/// An audit entry for every request and every real change (on/off, mode). The reason and
/// the time stamp also change when a quiet probe window ends; that is not a new event and
/// used to leave a second "Relay disabled" entry (lab: docs/findings/easytier-netns-lab.md
/// §14.2).
fn worth_auditing(old: &FallbackState, new: &FallbackState, requested: bool) -> bool {
    requested || old.enabled != new.enabled || old.mode != new.mode
}

#[cfg(test)]
mod tests {
    use super::*;
    use FallbackMode::*;

    #[test]
    fn a_quiet_probe_window_end_is_not_audited() {
        let off = FallbackState {
            enabled: false,
            mode: Auto,
            since: Some(100),
            reason: Some("Probe".into()),
        };
        let quiet = FallbackState {
            reason: None,
            since: Some(190),
            ..off.clone()
        };
        assert!(!worth_auditing(&off, &quiet, false));
        assert!(
            worth_auditing(&off, &quiet, true),
            "a request is always audited"
        );
        let on = FallbackState {
            enabled: true,
            ..off.clone()
        };
        assert!(worth_auditing(&off, &on, false));
        let forced = FallbackState {
            mode: ForceOff,
            ..off.clone()
        };
        assert!(worth_auditing(&off, &forced, false));
    }

    fn obs(pairs: &[(&str, i64)], holds: bool) -> Observation {
        Observation {
            unreachable: pairs
                .iter()
                .map(|(p, after)| (p.to_string(), (*after, format!("{p} 不通"))))
                .collect(),
            holds_without_relay: holds,
        }
    }

    #[test]
    fn switches_on_after_the_threshold() {
        let mut c = Controller::default();
        let ab = obs(&[("a ↔ b", FALLBACK_ON_AFTER_SECS)], false);
        c.step(0, &ab, Auto);
        c.step(FALLBACK_ON_AFTER_SECS - 1, &ab, Auto);
        assert!(!c.state.enabled);
        c.step(FALLBACK_ON_AFTER_SECS, &ab, Auto);
        assert!(c.state.enabled);
        assert_eq!(c.state.reason.as_deref(), Some("a ↔ b 不通"));
        // A brief glitch that clears does not count.
        let mut c = Controller::default();
        c.step(0, &ab, Auto);
        c.step(20, &obs(&[], true), Auto);
        c.step(40, &ab, Auto);
        c.step(40 + FALLBACK_ON_AFTER_SECS - 1, &ab, Auto);
        assert!(!c.state.enabled);
    }

    #[test]
    fn private_lines_wait_longer() {
        let mut c = Controller::default();
        let bc = obs(&[("b ↔ c", FALLBACK_LINE_ON_AFTER_SECS)], false);
        c.step(0, &bc, Auto);
        c.step(FALLBACK_ON_AFTER_SECS, &bc, Auto);
        assert!(!c.state.enabled);
        c.step(FALLBACK_LINE_ON_AFTER_SECS, &bc, Auto);
        assert!(c.state.enabled);
    }

    #[test]
    fn switches_off_only_when_the_network_holds() {
        let mut c = Controller::default();
        let ab = obs(&[("a ↔ b", FALLBACK_ON_AFTER_SECS)], false);
        c.step(0, &ab, Auto);
        c.step(30, &ab, Auto);
        assert!(c.state.enabled);
        let t = 30 + FALLBACK_OFF_PROBE_FIRST_SECS;
        // Reachable now (through the standby relay), but the public relays are still down.
        c.step(t, &obs(&[], false), Auto);
        assert!(c.state.enabled, "would black-hole: stay on");
        c.step(t + 3600, &obs(&[], false), Auto);
        assert!(c.state.enabled);
        // Public relays back: try switching off.
        c.step(t + 3610, &obs(&[], true), Auto);
        assert!(!c.state.enabled);
        // The probe window passes quietly: done, and the wait resets.
        c.step(
            t + 3610 + FALLBACK_PROBE_WINDOW_SECS + 1,
            &obs(&[], true),
            Auto,
        );
        assert!(!c.state.enabled);
        assert_eq!(c.probe, None);
        assert_eq!(c.wait, FALLBACK_OFF_PROBE_FIRST_SECS);
    }

    #[test]
    fn failed_probe_goes_back_on_at_once_and_backs_off() {
        let mut c = Controller::default();
        let ab = obs(&[("a ↔ b", FALLBACK_ON_AFTER_SECS)], false);
        c.step(0, &ab, Auto);
        c.step(30, &ab, Auto);
        let t = 30 + FALLBACK_OFF_PROBE_FIRST_SECS;
        c.step(t, &obs(&[], true), Auto);
        assert!(!c.state.enabled);
        // Within the window, no 30 s grace: straight back on.
        c.step(t + 10, &ab, Auto);
        assert!(c.state.enabled);
        assert_eq!(c.wait, 2 * FALLBACK_OFF_PROBE_FIRST_SECS);
        // The next try waits twice as long.
        c.step(
            t + 10 + FALLBACK_OFF_PROBE_FIRST_SECS,
            &obs(&[], true),
            Auto,
        );
        assert!(c.state.enabled);
        c.step(
            t + 10 + 2 * FALLBACK_OFF_PROBE_FIRST_SECS,
            &obs(&[], true),
            Auto,
        );
        assert!(!c.state.enabled);
        // Backoff is capped.
        for _ in 0..20 {
            c.wait = (c.wait * 2).min(FALLBACK_OFF_PROBE_MAX_SECS);
        }
        assert_eq!(c.wait, FALLBACK_OFF_PROBE_MAX_SECS);
    }

    #[test]
    fn manual_modes_override() {
        let mut c = Controller::default();
        c.step(0, &obs(&[], true), ForceOn);
        assert!(c.state.enabled);
        c.step(1, &obs(&[("a ↔ b", 30)], false), ForceOff);
        assert!(!c.state.enabled);
        c.step(1000, &obs(&[("a ↔ b", 30)], false), ForceOff);
        assert!(!c.state.enabled);
        // Back to automatic starts from scratch.
        c.step(1001, &obs(&[("a ↔ b", 30)], false), Auto);
        assert!(!c.state.enabled);
        c.step(1031, &obs(&[("a ↔ b", 30)], false), Auto);
        assert!(c.state.enabled);
    }

    #[test]
    fn the_owner_can_have_it_tried_without_waiting() {
        let gap = obs(&[("a ↔ b", 30)], false);
        let mut c = Controller::default();
        assert_eq!(c.retry_at(), None);
        c.step(0, &gap, Auto);
        c.step(30, &gap, Auto);
        assert!(c.state.enabled);
        assert_eq!(c.retry_at(), Some(30 + FALLBACK_OFF_PROBE_FIRST_SECS));
        c.try_now(100);
        assert!(!c.state.enabled && c.retry_at().is_none());
        // Somebody lost the others: back on at once, and the next try waits twice as long.
        c.step(105, &gap, Auto);
        assert!(c.state.enabled);
        assert_eq!(c.retry_at(), Some(105 + 2 * FALLBACK_OFF_PROBE_FIRST_SECS));
        // Fixed by hand: it does not try by itself.
        c.step(200, &gap, ForceOn);
        assert!(c.state.enabled && c.retry_at().is_none());
    }

    fn node(id: &str, bridge: bool, relays: &[&str], direct: &[&str]) -> Node {
        Node {
            id: id.into(),
            bridge,
            relays: relays.iter().map(|s| s.to_string()).collect(),
            direct: direct.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn connectivity_without_the_standby_relay() {
        // Everyone on one public relay.
        assert!(holds_without_relay(&[
            node("x1", false, &["p1"], &[]),
            node("b1", true, &["p1"], &[]),
            node("d1", true, &["p1"], &[]),
        ]));
        // Nobody on any public relay: only the standby relay held it together.
        assert!(!holds_without_relay(&[
            node("x1", false, &[], &[]),
            node("b1", true, &[], &[]),
        ]));
        // "A reaches relay 1, B only relay 2" with nobody in between.
        assert!(!holds_without_relay(&[
            node("a1", true, &["p1"], &[]),
            node("b1", true, &["p2"], &[]),
        ]));
        // ... a B on both relays passes traffic on ...
        assert!(holds_without_relay(&[
            node("a1", true, &["p1"], &[]),
            node("b1", true, &["p2"], &[]),
            node("b2", true, &["p1", "p2"], &[]),
        ]));
        // ... an X on both relays does not.
        assert!(!holds_without_relay(&[
            node("a1", true, &["p1"], &[]),
            node("b1", true, &["p2"], &[]),
            node("x1", false, &["p1", "p2"], &[]),
        ]));
        // A direct connection is enough for its two ends.
        assert!(holds_without_relay(&[
            node("x1", false, &[], &["b1"]),
            node("b1", true, &[], &[]),
        ]));
        // The VPS's main node is not a relay (agents never report it as one), and our
        // standby relay is filtered out before this check.
        assert!(holds_without_relay(&[node("s1", false, &[], &[])]));
    }
}
