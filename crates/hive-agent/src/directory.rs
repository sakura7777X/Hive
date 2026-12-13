//! The roster as this device knows it (from the desk's `directory` frames, plus private
//! lines for B and C). Used to find peers on the road and to pin their TLS keys.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use hive_proto::DeviceId;
use hive_proto::ws::PeerEntry;

use crate::tls::PinStore;

#[derive(Default)]
struct Inner {
    desk: Vec<PeerEntry>,
    /// Extra entries from private lines (B → its Cs, C → its B).
    lines: Vec<PeerEntry>,
}

pub struct Directory {
    inner: RwLock<Inner>,
    pins: Arc<PinStore>,
}

impl Directory {
    pub fn new(pins: Arc<PinStore>) -> Self {
        Self {
            inner: RwLock::new(Inner::default()),
            pins,
        }
    }

    pub fn pins(&self) -> Arc<PinStore> {
        self.pins.clone()
    }

    pub fn set_desk(&self, peers: Vec<PeerEntry>) {
        if let Ok(mut g) = self.inner.write() {
            g.desk = peers;
        }
        self.repin();
    }

    pub fn set_lines(&self, peers: Vec<PeerEntry>) {
        if let Ok(mut g) = self.inner.write() {
            g.lines = peers;
        }
        self.repin();
    }

    fn repin(&self) {
        let entries: Vec<(IpAddr, hive_proto::keys::PublicKey)> = self
            .all()
            .into_iter()
            .filter(|p| !p.revoked)
            .filter_map(|p| {
                let ip = p.ipv4.as_deref()?.split('/').next()?.parse().ok()?;
                Some((ip, p.pubkey))
            })
            .collect();
        self.pins.replace_all(entries);
    }

    pub fn all(&self) -> Vec<PeerEntry> {
        self.inner
            .read()
            .map(|g| g.desk.iter().chain(g.lines.iter()).cloned().collect())
            .unwrap_or_default()
    }

    pub fn get(&self, id: &DeviceId) -> Option<PeerEntry> {
        self.inner.read().ok().and_then(|g| {
            g.lines
                .iter()
                .chain(g.desk.iter())
                .find(|p| &p.device_id == id)
                .cloned()
        })
    }

    pub fn name_of(&self, id: &DeviceId) -> String {
        self.get(id)
            .map(|p| p.name)
            .unwrap_or_else(|| id.to_string())
    }

    /// Persisted copy so the road works before the desk answers (plan §8.2).
    pub fn to_json(&self) -> String {
        let desk = self
            .inner
            .read()
            .map(|g| g.desk.clone())
            .unwrap_or_default();
        serde_json::to_string(&desk).unwrap_or_else(|_| "[]".into())
    }

    pub fn load_json(&self, s: &str) {
        if let Ok(v) = serde_json::from_str::<Vec<PeerEntry>>(s) {
            self.set_desk(v);
        }
    }

    pub fn lookup_map(&self) -> HashMap<DeviceId, PeerEntry> {
        self.all()
            .into_iter()
            .map(|p| (p.device_id.clone(), p))
            .collect()
    }
}
