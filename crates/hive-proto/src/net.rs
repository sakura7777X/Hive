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

/// How main-network devices join the road (decision D-24). One switch for the whole main
/// network; private lines always use a shared line secret.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoadAdmission {
    /// EasyTier secure mode: A and S hold the network secret, every other device joins with
    /// its own pass card (过路卡). Revoking a device only voids its card.
    #[default]
    Credential,
    /// EasyTier plain mode: every main-network device holds the network secret. Revoking
    /// any of them rekeys the whole network, and the secret is rekeyed every 30 days.
    Shared,
}

/// How this device authenticates to the road.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RoadAuth {
    /// Holds the network secret. With `secure_mode` this is a management node that can issue
    /// credentials (A and S in credential admission); without it, a member of a plain-mode
    /// network (shared admission, private lines). Use
    /// [`NetworkAssignment::issues_credentials`] to ask "may this node issue cards".
    Secret { network_secret: String },
    /// Member: joins with its own revocable credential (过路卡). Secure mode only.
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
    /// Rekey generation of the network this belongs to (D-24): every rekey of the main
    /// network bumps it, and devices report the generation they run (heartbeat
    /// `NetStatus::generation`). Private lines and assignments from older desks: 0.
    #[serde(default)]
    pub generation: u64,
}

impl NetworkAssignment {
    /// Whether this node may issue pass cards on this network: it holds the secret and the
    /// network runs in secure mode. A plain-mode node would happily issue a card that is
    /// useless there (lab: docs/findings/shared-secret-netns.md X7), so callers ask this.
    pub fn issues_credentials(&self) -> bool {
        matches!(self.auth, RoadAuth::Secret { .. }) && self.secure_mode
    }
}

impl std::fmt::Debug for NetworkAssignment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkAssignment")
            .field("id", &self.id)
            .field("kind", &self.kind)
            // Not a secret, but unknown to revoked devices; anyone who knows it can squat it
            // on public nodes (D-24), so it stays out of logs.
            .field("network_name", &"<redacted>")
            .field("auth", &RoadAuthRedacted(&self.auth))
            .field("ipv4", &self.ipv4)
            .field("peers", &self.peers)
            .field("relay_data", &self.relay_data)
            .field("revision", &self.revision)
            .field("phase", &self.phase)
            .field("generation", &self.generation)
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
        /// The node's own EasyTier name.
        node: String,
        /// The address we reach it at, as in the relay list; `None` when the relay in use is
        /// not one of our own connections.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uri: Option<String>,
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

/// Extra ports a device opens on the road besides its agent port (D-24). Set only on the
/// device itself (local settings); the desk merely shows them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenPorts {
    #[serde(default)]
    pub tcp: Vec<u16>,
    #[serde(default)]
    pub udp: Vec<u16>,
}

impl OpenPorts {
    pub fn is_empty(&self) -> bool {
        self.tcp.is_empty() && self.udp.is_empty()
    }

    /// Sorted, without duplicates; refuses port 0, ports in `reserved` (the agent's own local
    /// API, EasyTier's RPC ports) and more than `limits::ROAD_OPEN_PORTS_MAX` in total.
    pub fn normalized(&self, reserved: &[u16]) -> Result<OpenPorts, String> {
        let clean = |v: &[u16]| -> Result<Vec<u16>, String> {
            let mut v = v.to_vec();
            v.sort_unstable();
            v.dedup();
            if let Some(p) = v.iter().find(|p| **p == 0 || reserved.contains(p)) {
                return Err(format!("port {p} cannot be opened on the road"));
            }
            Ok(v)
        };
        let out = OpenPorts {
            tcp: clean(&self.tcp)?,
            udp: clean(&self.udp)?,
        };
        if out.tcp.len() + out.udp.len() > crate::limits::ROAD_OPEN_PORTS_MAX {
            return Err(format!(
                "at most {} extra ports",
                crate::limits::ROAD_OPEN_PORTS_MAX
            ));
        }
        Ok(out)
    }
}

/// Why the road is being rekeyed (D-24).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RekeyReason {
    /// `road.rekey` from A or X without a change of admission.
    Manual,
    /// `road.rekey` with a different admission.
    AdmissionChange,
    /// A device that held the current network secret was revoked.
    Revocation,
    /// Shared admission: the secret is rekeyed every `limits::SHARED_REKEY_EVERY_SECS`.
    Scheduled,
    /// Shared admission: a main-network device's badge expired while it held the secret.
    BadgeExpired,
}

/// Where a rekey in progress stands, as shown on the dashboard.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RekeyState {
    /// The new network is decided; the VPS has not confirmed running it yet. With credential
    /// admission no cards are issued before that.
    WaitingForVps,
    /// Devices are moving to the new network.
    Moving,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RekeyProgress {
    pub generation: u64,
    pub state: RekeyState,
    pub reason: RekeyReason,
    /// Admission of the new network.
    pub admission: RoadAdmission,
    pub started_at: UnixTime,
    /// Valid main-network devices that report running `generation`, of `total`.
    pub moved: u32,
    pub total: u32,
}

/// The road as a whole, for the dashboard (`Summary::road`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoadOverview {
    pub admission: RoadAdmission,
    pub generation: u64,
    /// Present while a rekey is in progress.
    #[serde(default)]
    pub rekey: Option<RekeyProgress>,
}

/// How one device joins the road, for its device page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoadJoin {
    /// Joins with its own pass card valid until then; `None`: holds the network secret
    /// (A and S, every device with shared admission, a C on its private line).
    pub card_expires: Option<UnixTime>,
    /// Runs the current generation of its network (false while a rekey has not reached it).
    pub current: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_ports_are_cleaned_and_bounded() {
        let p = OpenPorts {
            tcp: vec![3389, 22, 3389],
            udp: vec![],
        };
        assert_eq!(p.normalized(&[7480]).unwrap().tcp, vec![22, 3389]);
        let reserved = OpenPorts {
            tcp: vec![7480],
            udp: vec![],
        };
        assert!(reserved.normalized(&[7480]).is_err());
        let zero = OpenPorts {
            tcp: vec![],
            udp: vec![0],
        };
        assert!(zero.normalized(&[]).is_err());
        let many = OpenPorts {
            tcp: (1..=10).collect(),
            udp: (1..=7).collect(),
        };
        assert!(many.normalized(&[]).is_err());
    }

    #[test]
    fn older_assignments_parse_and_names_stay_out_of_debug() {
        let json = r#"{"id":"main","kind":{"kind":"main"},"network_name":"hv-7Qm2xK9pLa",
            "auth":{"kind":"secret","network_secret":"S3CR3T"},"ipv4":"10.88.0.2/24","peers":[],
            "relay_data":"normal","private_mode":true,"secure_mode":true,"revision":4,
            "phase":{"phase":"active"}}"#;
        let a: NetworkAssignment = serde_json::from_str(json).unwrap();
        assert_eq!(a.generation, 0);
        assert!(a.issues_credentials());
        let d = format!("{a:?}");
        assert!(!d.contains("S3CR3T") && !d.contains("7Qm2xK9pLa"));
        let plain = NetworkAssignment {
            secure_mode: false,
            ..a
        };
        assert!(!plain.issues_credentials());
        assert_eq!(RoadAdmission::default(), RoadAdmission::Credential);
    }
}
