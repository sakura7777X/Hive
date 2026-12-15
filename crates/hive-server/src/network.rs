//! `GET /ui/v1/network`: how the devices reach each other right now, put together from
//! their last heartbeats. Read only; the standby relay is switched in [`crate::fallback`],
//! which judges by the same reports.

use crate::{
    fallback::{self, net, peer},
    now, relay_nodes, road,
    roster::Device,
    state::Ctx,
};
use anyhow::Result;
use hive_proto::{
    Role,
    limits::GREEN_WITHIN_SECS,
    net::{PathKind, RoadAdmission},
    ui::{NetworkLink, NetworkView, RelayNode, RelayNodeKind, RelaySeen},
};
use std::collections::{BTreeMap, HashSet};
use url::Url;

pub fn view(ctx: &Ctx) -> Result<NetworkView> {
    let t = now();
    let devices = Device::all(ctx.db)?;
    let mut online: Vec<&Device> = devices
        .iter()
        .filter(|d| !d.revoked && d.seen.is_some_and(|s| t - s <= GREEN_WITHIN_SECS))
        .collect();
    online.sort_by_key(|d| d.id().to_string());
    let controller = fallback::load(ctx.db)?;
    Ok(NetworkView {
        fallback_retry_at: controller.retry_at(),
        fallback: controller.state,
        nodes: nodes(ctx, &online)?,
        links: links(&online),
    })
}

/// The network a device is on: the main one, or a client's private line.
fn own_net(d: &Device) -> String {
    if d.badge.role == Role::C {
        format!("cline:{}", d.id())
    } else {
        "main".into()
    }
}

/// The network both devices are on, if there is one: a client has a road to its own
/// manager only.
fn shared_net(a: &Device, b: &Device) -> Option<String> {
    match (a.badge.role, b.badge.role) {
        (Role::C, _) if a.badge.manager.as_ref() == Some(b.id()) => Some(own_net(a)),
        (_, Role::C) if b.badge.manager.as_ref() == Some(a.id()) => Some(own_net(b)),
        (Role::C, _) | (_, Role::C) => None,
        _ => Some("main".into()),
    }
}

fn links(online: &[&Device]) -> Vec<NetworkLink> {
    let mut out = Vec::new();
    for (i, a) in online.iter().enumerate() {
        for b in &online[i + 1..] {
            let Some(id) = shared_net(a, b) else {
                continue;
            };
            let sides = [peer(a, b, &id), peer(b, a, &id)];
            let via_desk = a.desk_only() || b.desk_only() || a.prefer_desk || b.prefer_desk;
            let path = if via_desk {
                None
            } else if net(a, &id).is_none() || net(b, &id).is_none() {
                continue; // a stopped or broken road says nothing about the way between them
            } else {
                // The worse report counts, like for the standby relay: a device can still
                // list a route to someone who no longer reaches it.
                sides
                    .iter()
                    .map(|p| p.map_or(PathKind::Unreachable, |p| p.path.clone()))
                    .max_by_key(rank)
            };
            let known = || sides.iter().flatten();
            out.push(NetworkLink {
                a: a.id().clone(),
                b: b.id().clone(),
                path,
                latency_ms: (!via_desk)
                    .then(|| known().filter_map(|p| p.latency_ms).min())
                    .flatten(),
                loss_pct: (!via_desk)
                    .then(|| known().filter_map(|p| p.loss_pct).reduce(f32::max))
                    .flatten(),
            });
        }
    }
    out
}

/// Better ways first.
pub fn rank(p: &PathKind) -> u8 {
    match p {
        PathKind::Direct => 0,
        PathKind::Member { .. } => 1,
        PathKind::PublicRelay { .. } => 2,
        PathKind::Fallback => 3,
        PathKind::Unreachable => 4,
    }
}

fn node_name(uri: &str, url: Option<&Url>) -> String {
    url.and_then(|u| {
        let host = u.host_str()?;
        Some(
            u.port()
                .map_or_else(|| host.to_string(), |port| format!("{host}:{port}")),
        )
    })
    .unwrap_or_else(|| uri.to_string())
}

fn nodes(ctx: &Ctx, online: &[&Device]) -> Result<Vec<RelayNode>> {
    let road_cfg = &ctx.app.config.road;
    let host = ctx.app.config.public_url.host_str();
    let secure_mode = road::admission(ctx.db)? == RoadAdmission::Credential;
    let configured = relay_nodes::load(ctx)?;
    let vps = online.iter().find(|d| d.badge.role == Role::S);
    let mut found: BTreeMap<String, RelayNode> = BTreeMap::new();
    let mut inactive: HashSet<String> = HashSet::new();
    for cfg in &configured {
        let url = Url::parse(&cfg.uri).ok();
        if !cfg.enabled || (secure_mode && !cfg.secure) {
            inactive.insert(cfg.uri.clone());
        }
        found.insert(
            cfg.uri.clone(),
            RelayNode {
                kind: RelayNodeKind::Public,
                name: node_name(&cfg.uri, url.as_ref()),
                uri: cfg.uri.clone(),
                enabled: cfg.enabled,
                secure: cfg.secure,
                note: cfg.note.clone(),
                connected: 0,
                expected: 0,
                seen: vec![],
            },
        );
    }
    for d in online {
        let Some(n) = net(d, &own_net(d)) else {
            continue;
        };
        for node in &n.nodes {
            if inactive.contains(&node.uri) {
                continue;
            }
            let url = Url::parse(&node.uri).ok();
            let ours = host.is_some() && url.as_ref().and_then(|u| u.host_str()) == host;
            let port = url.as_ref().and_then(Url::port);
            let kind = match ours {
                true if port == Some(road_cfg.relay_port) => RelayNodeKind::Standby,
                true => RelayNodeKind::Introducer,
                false => RelayNodeKind::Public,
            };
            // A device can still report a relay for a moment after the owner removed it.
            if kind == RelayNodeKind::Public && !found.contains_key(&node.uri) {
                continue;
            }
            let entry = found.entry(node.uri.clone()).or_insert_with(|| RelayNode {
                kind,
                name: node_name(&node.uri, url.as_ref()),
                uri: node.uri.clone(),
                enabled: true,
                secure: true,
                note: String::new(),
                connected: 0,
                expected: 0,
                seen: vec![],
            });
            entry.expected += 1;
            entry.connected += u32::from(node.up);
            entry.seen.push(RelaySeen {
                device: d.id().clone(),
                up: node.up,
                // The introducer is the VPS itself, so the way to it is measured.
                latency_ms: node.latency_ms.or_else(|| {
                    let vps = vps.filter(|_| kind == RelayNodeKind::Introducer)?;
                    peer(d, vps, &n.id)
                        .filter(|p| p.path == PathKind::Direct)?
                        .latency_ms
                }),
            });
        }
    }
    let mut list: Vec<RelayNode> = found.into_values().collect();
    list.sort_by_key(|n| (n.kind as u8, n.name.clone()));
    Ok(list)
}
