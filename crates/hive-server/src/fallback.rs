use crate::{
    db::{get, put},
    now,
    roster::{self, Device},
    state::Ctx,
};
use anyhow::Result;
use hive_proto::{
    DeviceId,
    audit::AuditKind,
    envelope::FallbackMode,
    limits::{
        FALLBACK_OFF_PROBE_FIRST_SECS, FALLBACK_OFF_PROBE_MAX_SECS, FALLBACK_ON_AFTER_SECS,
        GREEN_WITHIN_SECS,
    },
    net::{FallbackState, PathKind},
    ws::NotifyLevel,
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize, Deserialize)]
pub struct Controller {
    pub state: FallbackState,
    missing: BTreeMap<String, i64>,
    probe: Option<i64>,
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
impl Controller {
    fn step(&mut self, t: i64, unreachable: BTreeSet<String>, mode: FallbackMode) {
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
        if s.enabled {
            if t - s.since.unwrap_or(t) >= self.wait {
                s.enabled = false;
                s.since = Some(t);
                s.reason = Some("Probe".into());
                self.probe = Some(t);
                self.missing.clear();
            }
            return;
        }
        self.missing.retain(|pair, _| unreachable.contains(pair));
        for p in unreachable {
            self.missing.entry(p).or_insert(t);
        }
        if self
            .probe
            .is_some_and(|start| t - start > FALLBACK_ON_AFTER_SECS)
        {
            self.probe = None;
            self.wait = FALLBACK_OFF_PROBE_FIRST_SECS;
            s.reason = None;
        }
        if let Some((pair, _)) = self
            .missing
            .iter()
            .find(|(_, start)| self.probe.is_some() || t - **start >= FALLBACK_ON_AFTER_SECS)
        {
            if self.probe.take().is_some() {
                self.wait = (self.wait * 2).min(FALLBACK_OFF_PROBE_MAX_SECS);
            }
            s.enabled = true;
            s.since = Some(t);
            s.reason = Some(format!("{pair} unreachable"));
        }
    }
}
pub fn load(db: &Connection) -> Result<Controller> {
    Ok(get(db, "system", "fallback")?.unwrap_or_default())
}

#[test]
fn probe_backoff_and_overrides() {
    use FallbackMode::*;
    let mut c = Controller::default();
    let pair = || BTreeSet::from(["a:b".into()]);
    c.step(0, pair(), Auto);
    c.step(59, pair(), Auto);
    assert!(!c.state.enabled);
    c.step(60, pair(), Auto);
    assert!(c.state.enabled);
    c.step(660, BTreeSet::new(), Auto);
    assert!(!c.state.enabled);
    c.step(690, pair(), Auto);
    assert!(c.state.enabled);
    c.step(1290, pair(), Auto);
    assert!(c.state.enabled);
    c.step(1890, BTreeSet::new(), Auto);
    assert!(!c.state.enabled);
    c.step(1951, BTreeSet::new(), Auto);
    assert_eq!(c.wait, 600);
    c.step(2000, BTreeSet::new(), ForceOn);
    assert!(c.state.enabled);
    c.step(2001, pair(), ForceOff);
    assert!(!c.state.enabled);
    c.step(3000, pair(), Auto);
    assert!(!c.state.enabled);
}
fn reaches(a: &Device, b: &Device) -> bool {
    a.hb.iter()
        .flat_map(|h| &h.road.networks)
        .filter(|n| n.id == "main" && n.running)
        .flat_map(|n| &n.peers)
        .any(|p| {
            !matches!(p.path, PathKind::Unreachable)
                && (p.device.as_ref() == Some(b.id())
                    || (p.device.is_none() && p.ipv4.is_some() && p.ipv4 == b.ip()))
        })
}
pub fn tick(ctx: &mut Ctx, request: Option<(&DeviceId, FallbackMode)>) -> Result<()> {
    let t = now();
    let mut c = load(ctx.db)?;
    let old = c.state.clone();
    let devices = Device::all(ctx.db)?;
    let live = ctx.app.live.lock().unwrap();
    let online: Vec<_> = devices
        .iter()
        .filter(|d| {
            d.main()
                && !d.revoked
                && live.contains_key(d.id())
                && d.seen.is_some_and(|s| t - s <= GREEN_WITHIN_SECS)
        })
        .collect();
    drop(live);
    let mut pairs = BTreeSet::new();
    for (i, a) in online.iter().enumerate() {
        for b in &online[i + 1..] {
            if !reaches(a, b) && !reaches(b, a) {
                pairs.insert(format!("{}:{}", a.id(), b.id()));
            }
        }
    }
    c.step(t, pairs, request.map_or(old.mode, |(_, m)| m));
    put(ctx.db, "system", "fallback", &c)?;
    if old.enabled != c.state.enabled {
        roster::refresh_vps(ctx)?;
        let (key, title) = if c.state.enabled {
            ("fallback_on", "兜底中继已启用")
        } else {
            ("fallback_off", "兜底中继已关闭")
        };
        ctx.notify(key, title, None, NotifyLevel::Warning)?;
    }
    if request.is_some() || old != c.state {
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
