//! `GET /ui/v1/network`: how the devices reach each other right now, put together from
//! their last heartbeats. Read only; the standby relay is switched in [`crate::fallback`],
//! which judges by the same reports.

use crate::{
    fallback::{self, net, peer},
    now,
    roster::Device,
    state::Ctx,
};
use anyhow::Result;
use hive_proto::{
    Role,
    limits::GREEN_WITHIN_SECS,
    net::PathKind,
    ui::{NetworkLink, NetworkView, RelayNode, RelayNodeKind, RelaySeen},
};
use std::collections::BTreeMap;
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
        nodes: nodes(ctx, &online),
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
            let path = if a.desk_only() || b.desk_only() {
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
                latency_ms: known().filter_map(|p| p.latency_ms).min(),
                loss_pct: known().filter_map(|p| p.loss_pct).reduce(f32::max),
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

fn nodes(ctx: &Ctx, online: &[&Device]) -> Vec<RelayNode> {
    let road = &ctx.app.config.road;
    let host = ctx.app.config.public_url.host_str();
    let vps = online.iter().find(|d| d.badge.role == Role::S);
    let mut found: BTreeMap<String, RelayNode> = BTreeMap::new();
    for d in online {
        let Some(n) = net(d, &own_net(d)) else {
            continue;
        };
        for node in &n.nodes {
            let url = Url::parse(&node.uri).ok();
            let ours = host.is_some() && url.as_ref().and_then(|u| u.host_str()) == host;
            let port = url.as_ref().and_then(Url::port);
            let kind = match ours {
                true if port == Some(road.relay_port) => RelayNodeKind::Standby,
                true => RelayNodeKind::Introducer,
                false => RelayNodeKind::Public,
            };
            let entry = found.entry(node.uri.clone()).or_insert_with(|| RelayNode {
                kind,
                name: url
                    .as_ref()
                    .and_then(|u| Some(format!("{}:{}", u.host_str()?, u.port()?)))
                    .unwrap_or_else(|| node.uri.clone()),
                uri: node.uri.clone(),
                enabled: true,
                secure: kind != RelayNodeKind::Public
                    || road.peers.iter().any(|p| p.uri == node.uri && p.secure),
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
    list
}
