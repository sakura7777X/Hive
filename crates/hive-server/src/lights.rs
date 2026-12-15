use crate::{db::all, now, roster::Device};
use anyhow::Result;
use hive_proto::{
    DeviceId, Role,
    badge::HolderKind,
    device::{DeviceKind, DeviceStatus, DeviceView, compute_light},
    grant::Grant,
    net::{PathKind, RoadAuth, RoadJoin},
    policy::{Capability, Decision, PolicyInput, decide},
    ui::Viewer,
};
use rusqlite::Connection;

pub fn capabilities(id: &DeviceId, role: Role, d: &Device, grants: &[Grant]) -> Vec<Capability> {
    if d.revoked {
        return vec![];
    }
    Capability::ALL
        .into_iter()
        .filter(|&cap| {
            match decide(&PolicyInput {
                caller_role: role,
                caller_id: id,
                caller_manager: None,
                target_role: d.badge.role,
                target_id: d.id(),
                target_manager: d.badge.manager.as_ref(),
                cap,
                settings: Default::default(),
            }) {
                Decision::Allow => true,
                Decision::Deny => false,
                Decision::NeedsGrant => {
                    cap.grantable()
                        && grants
                            .iter()
                            .any(|g| &g.grantor == d.id() && g.covers(id, cap, now()))
                }
            }
        })
        .collect()
}
pub fn view(d: &Device, generation: u64) -> DeviceView {
    let b = &d.badge;
    let h = d.hb.as_ref();
    let kind = match b.role {
        _ if b.holder == HolderKind::Browser => DeviceKind::Browser,
        Role::S => DeviceKind::Server,
        Role::D => DeviceKind::Storage,
        _ => DeviceKind::Computer,
    };
    let status = if d.revoked {
        DeviceStatus::Revoked
    } else if d.road_off() && !d.desk_only() {
        DeviceStatus::Disconnected
    } else {
        DeviceStatus::Active
    };
    let path = if d.prefer_desk || d.desk_only() {
        None
    } else {
        h.into_iter()
            .flat_map(|h| &h.road.networks)
            .filter(|n| n.id == "main" || b.role == Role::C)
            .flat_map(|n| &n.peers)
            .map(|p| &p.path)
            .min_by_key(|p| match p {
                PathKind::Direct => 0,
                PathKind::Member { .. } => 1,
                PathKind::PublicRelay { .. } => 2,
                PathKind::Fallback => 3,
                PathKind::Unreachable => 4,
            })
            .cloned()
    };
    let metrics = h.map(|h| h.metrics.clone());
    let update_available = d.update.clone().filter(|v| Some(v) != d.version.as_ref());
    let (light, light_reason) = compute_light(
        status,
        now(),
        d.seen,
        metrics.as_ref(),
        path.as_ref(),
        update_available.is_some(),
        d.prefer_desk || h.is_some_and(|h| h.road.ready(d.main())),
    );
    let mut meta = d.meta.clone();
    meta.location = d.effective_location();
    DeviceView {
        device_id: d.id().clone(),
        role: b.role,
        kind,
        meta,
        status,
        light,
        light_reason,
        platform: d.platform,
        hostname: d.hostname.clone(),
        agent_version: d.version.clone(),
        update_available,
        last_seen: d.seen,
        online_since: d.since,
        metrics,
        busy: h.map(|h| h.busy),
        path,
        ipv4: if d.desk_only() { None } else { d.ip() },
        manager: b.manager.clone(),
        badge_valid_until: Some(b.valid_until),
        viewer_capabilities: vec![],
        road_join: if b.role == Role::C && d.line.is_some() {
            let line = format!("cline:{}", d.id());
            Some(RoadJoin {
                card_expires: None,
                current: h.is_some_and(|h| {
                    h.road
                        .networks
                        .iter()
                        .any(|n| n.id == line && n.running && n.generation == Some(0))
                }),
            })
        } else if d.desk_only() {
            None
        } else {
            d.assignment.as_ref().map(|a| RoadJoin {
                card_expires: matches!(a.auth, RoadAuth::Credential { .. }).then_some(d.expires),
                current: d.reported_generation() == Some(generation),
            })
        },
        open_ports: h.map(|h| h.road.open_ports.clone()).unwrap_or_default(),
        pubkey: Some(b.pubkey.clone()),
        desk_only: d.desk_only(),
        prefer_desk: d.prefer_desk,
    }
}
pub fn for_viewer(db: &Connection, d: &Device, viewer: &Viewer) -> Result<DeviceView> {
    let mut v = view(d, crate::road::generation(db)?);
    if viewer.can_sign {
        v.viewer_capabilities = capabilities(&viewer.device_id, viewer.role, d, &all(db, "grant")?);
    }
    Ok(v)
}
