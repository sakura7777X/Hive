//! Dashboard views of devices (plan §12).

use serde::{Deserialize, Serialize};

use crate::heartbeat::{Busy, Metrics};
use crate::ids::{DeviceId, Platform, Role, UnixTime};
use crate::net::PathKind;
use crate::policy::Capability;

/// Editable card data (name, note, avatar). Stored at the front desk; edits are `meta.set`
/// letters signed by an X device/browser (or an A).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceMeta {
    pub name: String,
    #[serde(default)]
    pub note: String,
    /// `data:image/...;base64,...` (≤ `limits::AVATAR_MAX`).
    #[serde(default)]
    pub avatar: Option<String>,
    /// Rough location for the world map: the owner's choice, or what the desk looked up for
    /// the public IP the device connects from ([`GeoHint::auto`]).
    #[serde(default)]
    pub location: Option<GeoHint>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoHint {
    /// e.g. "Tokyo, JP"
    pub label: String,
    /// Degrees ×1000 (integers keep `Eq` and JSON stable).
    pub lat_milli: i32,
    pub lon_milli: i32,
    /// Looked up by the desk from the public IP, not set by the owner. In a `meta.set`
    /// letter: forget the owner's choice and go by the IP again (the rest is ignored).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto: bool,
}

/// Traffic light (plan §8.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Light {
    /// Heartbeat within 90 s and road healthy.
    Green,
    /// Heartbeat OK but only via relay/fallback, or resources > 90 %, or outdated version.
    Yellow,
    /// No heartbeat for more than 3 minutes.
    Red,
    /// Deliberately offline, suspended or revoked.
    Gray,
}

/// Lifecycle of a device in the roster.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceStatus {
    /// Invited / enrolled, waiting for its badge.
    Pending,
    Active,
    /// Road stopped on purpose (一键断开) — still talks to the desk.
    Disconnected,
    Revoked,
}

/// What kind of thing to draw (icons only — never shown as a role).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Computer,
    Server,
    Phone,
    Browser,
    Storage,
}

/// One device card.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeviceView {
    pub device_id: DeviceId,
    /// Shown only to the owner (decision D-26); never to agents' or clients' views.
    pub role: Role,
    pub kind: DeviceKind,
    pub meta: DeviceMeta,
    pub status: DeviceStatus,
    pub light: Light,
    /// Short explanation for yellow/red lights ("只能走中继", "磁盘 93%").
    #[serde(default)]
    pub light_reason: Option<String>,
    pub platform: Platform,
    pub hostname: Option<String>,
    pub agent_version: Option<String>,
    pub update_available: Option<String>,
    pub last_seen: Option<UnixTime>,
    pub online_since: Option<UnixTime>,
    pub metrics: Option<Metrics>,
    pub busy: Option<Busy>,
    /// Best path from the network's point of view (direct / relay / fallback).
    pub path: Option<PathKind>,
    pub ipv4: Option<String>,
    /// For a C: its B.
    pub manager: Option<DeviceId>,
    pub badge_valid_until: Option<UnixTime>,
    /// What **the viewer** may do on this device. UIs show exactly these features and
    /// nothing else (没有的功能直接不出现).
    pub viewer_capabilities: Vec<Capability>,
    /// How it joins the road (D-24); `None` before its first assignment.
    #[serde(default)]
    pub road_join: Option<crate::net::RoadJoin>,
    /// The device's public key from its badge (public, like the badge itself). A needs it
    /// to sign a revocation for a C, which is not in A's peer directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey: Option<crate::keys::PublicKey>,
    /// Extra ports it opened on the road (its own local settings, D-24).
    #[serde(default)]
    pub open_ports: crate::net::OpenPorts,
    /// It never joins the road and is reached through the front desk only (`desk_only`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub desk_only: bool,
    /// The owner wants everything to and from it to go through the front desk, even though
    /// it is on the road (a relayed road can be slower than the desk).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub prefer_desk: bool,
}

/// A point of the 24 h / 30 d history (plan §12.4).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct MetricsPoint {
    pub at: UnixTime,
    pub cpu_pct: f32,
    pub mem_pct: f32,
    pub disk_pct: f32,
    pub rx_bps: u64,
    pub tx_bps: u64,
}

/// Compute the traffic light from the latest data (shared by desk and UI for consistency).
pub fn compute_light(
    status: DeviceStatus,
    now: UnixTime,
    last_seen: Option<UnixTime>,
    metrics: Option<&Metrics>,
    path: Option<&PathKind>,
    outdated: bool,
    road_ready: bool,
) -> (Light, Option<String>) {
    match status {
        DeviceStatus::Revoked | DeviceStatus::Disconnected => return (Light::Gray, None),
        DeviceStatus::Pending => return (Light::Gray, Some("等待批准".into())),
        DeviceStatus::Active => {}
    }
    let Some(seen) = last_seen else {
        return (Light::Red, Some("从未上线".into()));
    };
    let age = now - seen;
    if age > crate::limits::RED_AFTER_SECS {
        return (Light::Red, Some("超过 3 分钟没有心跳".into()));
    }
    if !road_ready {
        return (Light::Yellow, Some("道路尚未就绪".into()));
    }
    if let Some(m) = metrics {
        let pct = |u: u64, t: u64| {
            if t == 0 {
                0.0
            } else {
                u as f64 * 100.0 / t as f64
            }
        };
        if pct(m.disk_used, m.disk_total) >= 90.0 {
            return (Light::Yellow, Some("磁盘超过 90%".into()));
        }
        if pct(m.mem_used, m.mem_total) >= 90.0 {
            return (Light::Yellow, Some("内存超过 90%".into()));
        }
        if m.cpu_pct >= 90.0 {
            return (Light::Yellow, Some("CPU 超过 90%".into()));
        }
    }
    match path {
        Some(PathKind::Fallback) => return (Light::Yellow, Some("正在走兜底中继".into())),
        Some(PathKind::PublicRelay { .. }) => return (Light::Yellow, Some("只能走中继".into())),
        Some(PathKind::Unreachable) => return (Light::Yellow, Some("道路不通".into())),
        _ => {}
    }
    if outdated {
        return (Light::Yellow, Some("版本落后".into()));
    }
    if age > crate::limits::GREEN_WITHIN_SECS {
        return (Light::Yellow, Some("心跳延迟".into()));
    }
    (Light::Green, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lights() {
        let now = 10_000;
        let m = Metrics {
            mem_total: 100,
            mem_used: 10,
            disk_total: 100,
            disk_used: 10,
            ..Default::default()
        };
        assert_eq!(
            compute_light(
                DeviceStatus::Active,
                now,
                Some(now - 10),
                Some(&m),
                Some(&PathKind::Direct),
                false,
                true
            )
            .0,
            Light::Green
        );
        assert_eq!(
            compute_light(
                DeviceStatus::Active,
                now,
                Some(now - 200),
                Some(&m),
                None,
                false,
                false
            )
            .0,
            Light::Red
        );
        assert_eq!(
            compute_light(
                DeviceStatus::Revoked,
                now,
                Some(now),
                Some(&m),
                None,
                false,
                false
            )
            .0,
            Light::Gray
        );
        assert_eq!(
            compute_light(
                DeviceStatus::Active,
                now,
                Some(now),
                Some(&m),
                Some(&PathKind::Fallback),
                false,
                true
            )
            .0,
            Light::Yellow
        );
        let full = Metrics {
            disk_total: 100,
            disk_used: 95,
            ..m.clone()
        };
        assert_eq!(
            compute_light(
                DeviceStatus::Active,
                now,
                Some(now),
                Some(&full),
                None,
                false,
                true
            )
            .0,
            Light::Yellow
        );
        assert_eq!(
            compute_light(
                DeviceStatus::Active,
                now,
                Some(now),
                Some(&m),
                None,
                true,
                true
            )
            .0,
            Light::Yellow
        );
    }
}
