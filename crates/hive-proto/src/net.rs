//! Network assignments: what a device needs to join a road (plan §6, §7, §9).
//!
//! These are EasyTier-agnostic *descriptions*. Only `hive-et` turns them into
//! EasyTier config files and command lines (so a different road could be plugged in by
//! replacing that one crate).

use serde::{Deserialize, Serialize};

use crate::ids::{DeviceId, UnixTime};

/// Which road this is.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NetKind {
    /// The main network: X, A, B, D, S.
    Main,
    /// A private line between one B and one C.
    CLine { b: DeviceId, c: DeviceId },
    /// The VPS's standby relay (decision D-07, revised 2026-12-14): a second node of the
    /// main network, without an address, that carries data for the main network and the
    /// whitelisted private lines. It runs in its own process and only while the fallback
    /// is on; every member already lists its address, so starting it is the whole switch.
    Relay,
}

/// How this device authenticates to the road.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RoadAuth {
    /// Management node: holds the network secret and can issue credentials.
    Secret { network_secret: String },
    /// Member: joins with its own revocable credential (过路卡).
    Credential { credential: String },
}

impl std::fmt::Debug for RoadAuthRedacted<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            RoadAuth::Secret { .. } => f.write_str("Secret(<redacted>)"),
            RoadAuth::Credential { .. } => f.write_str("Credential(<redacted>)"),
        }
    }
}

/// Wrapper for logging a `RoadAuth` without its secret.
pub struct RoadAuthRedacted<'a>(pub &'a RoadAuth);

/// A node to connect to first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapPeer {
    /// e.g. `tcp://public.easytier.cn:11010`, `wss://hive.example.com:11012`.
    pub uri: String,
    /// EasyTier public key to pin (base64). Known for our own VPS; unknown for public nodes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
}

/// Whether this node relays other members' data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayData {
    /// Normal member behaviour (decided by the credential's allow-relay flag).
    Normal,
    /// Help with hole punching / control traffic only, never carry data (the VPS by default).
    ControlOnly,
}

/// Lifecycle of an assignment during a two-phase rekey (plan §9.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum AssignmentPhase {
    /// In use.
    Active,
    /// New network being brought up next to the old one; not yet used by programs.
    Standby,
    /// Old network kept running until `until`, then removed.
    Retiring { until: UnixTime },
}

/// Everything a device needs to bring up one EasyTier network.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkAssignment {
    /// Stable id: `"main"` or `"cline:<c device id>"`; a rekey keeps the id and bumps `revision`.
    pub id: String,
    pub kind: NetKind,
    /// Random name like `hv-7Qm2xK9pLa` (never meaningful).
    pub network_name: String,
    pub auth: RoadAuth,
    /// This device's address with prefix, e.g. `10.88.0.5/24`. Empty for
    /// [`NetKind::Relay`] (the standby relay has no address).
    pub ipv4: String,
    /// Bootstrap peers (public nodes, the VPS). Every member of a network gets the same list
    /// (decision D-02), so members always meet each other somewhere.
    pub peers: Vec<BootstrapPeer>,
    /// Listening URIs (usually empty; the VPS listens publicly).
    #[serde(default)]
    pub listeners: Vec<String>,
    pub relay_data: RelayData,
    /// Private mode: refuse to serve networks we don't know.
    pub private_mode: bool,
    /// Secure mode (per-pair keys, credentials).
    pub secure_mode: bool,
    /// Only for nodes that relay foreign networks (the VPS for C lines): exact network names
    /// allowed to use this node's relay. `None` = not a shared relay.
    #[serde(default)]
    pub relay_network_whitelist: Option<Vec<String>>,
    pub revision: u64,
    pub phase: AssignmentPhase,
}

impl std::fmt::Debug for NetworkAssignment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkAssignment")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("network_name", &self.network_name)
            .field("auth", &RoadAuthRedacted(&self.auth))
            .field("ipv4", &self.ipv4)
            .field("peers", &self.peers)
            .field("relay_data", &self.relay_data)
            .field("revision", &self.revision)
            .field("phase", &self.phase)
            .finish_non_exhaustive()
    }
}

/// How a device reaches another device right now (from EasyTier's route table).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PathKind {
    Direct,
    /// Through another member (multi-hop mesh).
    Member {
        via: Option<DeviceId>,
    },
    /// Through a public (community) relay node.
    PublicRelay {
        node: String,
    },
    /// Through the VPS last-resort relay.
    Fallback,
    Unreachable,
}

/// Fallback relay state as shown on the dashboard (plan §7.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackState {
    pub enabled: bool,
    pub mode: crate::envelope::FallbackMode,
    pub since: Option<UnixTime>,
    /// Human-readable reason (e.g. "b2 ↔ d1 unreachable for 64 s").
    pub reason: Option<String>,
}
