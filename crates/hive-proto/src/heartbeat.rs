//! Heartbeats (报平安), every `limits::HEARTBEAT_SECS` seconds (plan §8.4).
//!
//! Sent over the authenticated WebSocket to the front desk. A C's heartbeat is signed by
//! the C and forwarded by its B (decision D-12: a C only ever talks to its B).

use serde::{Deserialize, Serialize};

use crate::ids::{DeviceId, Platform, UnixTime};
use crate::net::{OpenPorts, PathKind};
use crate::signed::SignedType;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Metrics {
    /// 0–100, whole machine.
    pub cpu_pct: f32,
    pub mem_used: u64,
    pub mem_total: u64,
    /// Disk holding the Hive folders.
    pub disk_used: u64,
    pub disk_total: u64,
    /// Bytes per second, all interfaces, averaged over the last interval.
    pub net_rx_bps: u64,
    pub net_tx_bps: u64,
    pub uptime_secs: u64,
    #[serde(default)]
    pub load1: Option<f32>,
}

/// One peer as seen on one network.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PeerLink {
    /// Resolved from the roster when the virtual IP is known.
    pub device: Option<DeviceId>,
    pub ipv4: Option<String>,
    pub path: PathKind,
    pub latency_ms: Option<u32>,
    #[serde(default)]
    pub loss_pct: Option<f32>,
}

/// One bootstrap/public node as seen by this device.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NodeStatus {
    pub uri: String,
    pub up: bool,
    pub latency_ms: Option<u32>,
}

/// Status of one EasyTier network on this device.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NetStatus {
    /// Assignment id (`"main"`, `"cline:<c>"`).
    pub id: String,
    pub running: bool,
    pub ipv4: Option<String>,
    pub peers: Vec<PeerLink>,
    pub nodes: Vec<NodeStatus>,
    /// Relay nodes this device is directly connected to right now: public nodes by name,
    /// plus our standby relay. The desk uses this to judge whether the network would hold
    /// together without the standby relay before switching it off.
    #[serde(default)]
    pub relays: Vec<String>,
    /// Rekey generation of the assignment this network runs (D-24); the desk counts who has
    /// moved to a new main network from this.
    #[serde(default)]
    pub generation: Option<u64>,
}

/// How this device runs the road.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoadMode {
    /// Virtual network adapter.
    Tun,
    /// No adapter (containers without root): inbound via virtual IP, outbound via SOCKS5.
    NoTun,
    /// The road is deliberately stopped (一键断开).
    Stopped,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RoadStatus {
    pub mode: RoadMode,
    pub et_version: Option<String>,
    pub networks: Vec<NetStatus>,
    /// Extra ports this device opened on the main network (local settings, D-24).
    #[serde(default)]
    pub open_ports: OpenPorts,
    /// This device never runs the road, by its own configuration (`desk_only`): everything
    /// to and from it goes through the front desk. `mode` is then always `Stopped`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub desk_only: bool,
}

impl RoadStatus {
    pub fn ready(&self, main: bool) -> bool {
        self.desk_only
            || (self.mode != RoadMode::Stopped
                && !self.networks.is_empty()
                && self.networks.iter().all(|n| n.running)
                && (!main || self.networks.iter().any(|n| n.id == "main")))
    }
}

/// Work in progress, used to decide whether a silent update may run now (plan §13.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Busy {
    pub transfers: u32,
    pub execs: u32,
    pub shells: u32,
    /// Seconds since the local user last touched keyboard/mouse (desktop devices only).
    #[serde(default)]
    pub user_idle_secs: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Heartbeat {
    pub v: u8,
    pub device_id: DeviceId,
    /// Monotonic per agent process start.
    pub seq: u64,
    pub at: UnixTime,
    pub agent_version: String,
    /// This process passed local startup checks (D-10), independent of desk connectivity.
    #[serde(default)]
    pub update_confirmed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_order: Option<crate::Nonce>,
    pub platform: Platform,
    pub hostname: String,
    pub metrics: Metrics,
    pub road: RoadStatus,
    pub busy: Busy,
    /// Local clock minus the desk's clock, as last measured (never used to set the clock).
    #[serde(default)]
    pub clock_skew_secs: Option<i64>,
}

impl SignedType for Heartbeat {
    const DOMAIN: &'static str = "hive/heartbeat/v1";
}
