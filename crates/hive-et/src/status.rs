//! EasyTier peer/route rows → `hive_proto::heartbeat::NetStatus`.
//!
//! We set every node's EasyTier hostname to its device id, so peers map to devices
//! without a lookup. Paths through relays are classified best-effort; the exact `cost`
//! texts for relayed peers are still 未验证 (lab §10), so unknown texts become `Member`.

use hive_proto::DeviceId;
use hive_proto::heartbeat::{NetStatus, NodeStatus, PeerLink};
use hive_proto::net::PathKind;

use crate::cli::{PeerRow, RouteRow};

/// Context to classify paths.
#[derive(Clone, Debug, Default)]
pub struct PathHints {
    /// EasyTier hostname of our VPS (the last-resort relay).
    pub vps_hostname: Option<String>,
}

/// Build the status of one network from `peer list` + `route list`.
pub fn net_status(
    id: &str,
    running: bool,
    my_ipv4: Option<String>,
    peers: &[PeerRow],
    routes: &[RouteRow],
    nodes: Vec<NodeStatus>,
    hints: &PathHints,
) -> NetStatus {
    let mut links = Vec::new();
    for r in routes {
        if r.path_len == 0 && r.next_hop_hostname.is_none() && r.next_hop_ipv4.is_none() {
            // our own row
            if Some(&r.ipv4) == Some(&my_ipv4) || r.path_len == 0 {
                continue;
            }
        }
        let peer = peers.iter().find(|p| p.hostname == r.hostname);
        let device = DeviceId::parse(&r.hostname).ok();
        let path = classify(r, peer, hints);
        links.push(PeerLink {
            device,
            ipv4: r.ipv4.clone(),
            path,
            latency_ms: peer
                .and_then(|p| p.latency_ms)
                .or(r.path_latency_ms)
                .map(|x| x.round().max(0.0) as u32),
            loss_pct: peer.and_then(|p| p.loss_rate).map(|x| (x * 100.0) as f32),
        });
    }
    NetStatus {
        id: id.to_string(),
        running,
        ipv4: my_ipv4,
        peers: links,
        nodes,
    }
}

fn classify(r: &RouteRow, peer: Option<&PeerRow>, hints: &PathHints) -> PathKind {
    if let (Some(vps), Some(hop)) = (&hints.vps_hostname, &r.next_hop_hostname) {
        if hop == vps && r.hostname != *vps {
            return PathKind::Fallback;
        }
    }
    match (&r.next_hop_hostname, r.path_len) {
        (None, _) | (_, 0 | 1) => {
            // A direct neighbour. EasyTier marks relayed-by-foreign-node peers in `cost`.
            let cost = peer
                .map(|p| p.cost.to_ascii_lowercase())
                .unwrap_or_default();
            if cost.contains("relay") {
                PathKind::PublicRelay { node: cost }
            } else {
                PathKind::Direct
            }
        }
        (Some(hop), _) => PathKind::Member {
            via: DeviceId::parse(hop).ok(),
        },
    }
}

/// The single best path among all peers of the main network (for the dashboard summary).
pub fn summarize(status: &NetStatus) -> Option<PathKind> {
    let rank = |p: &PathKind| match p {
        PathKind::Direct => 0,
        PathKind::Member { .. } => 1,
        PathKind::PublicRelay { .. } => 2,
        PathKind::Fallback => 3,
        PathKind::Unreachable => 4,
    };
    status.peers.iter().map(|l| l.path.clone()).min_by_key(rank)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(host: &str, hop: Option<&str>, len: u32) -> RouteRow {
        RouteRow {
            ipv4: Some(format!("10.88.0.{}", host.len())),
            hostname: host.into(),
            next_hop_ipv4: hop.map(|_| "10.88.0.99".into()),
            next_hop_hostname: hop.map(String::from),
            path_len: len,
            path_latency_ms: Some(20.0),
        }
    }

    #[test]
    fn classifies_paths() {
        let hints = PathHints {
            vps_hostname: Some("s1-0001".into()),
        };
        let routes = vec![
            route("me-0001", None, 0),
            route("b2-7f3a", None, 1),
            route("d1-0001", Some("b2-7f3a"), 2),
            route("x1-0001", Some("s1-0001"), 2),
        ];
        let st = net_status(
            "main",
            true,
            Some("10.88.0.7".into()),
            &[],
            &routes,
            vec![],
            &hints,
        );
        assert_eq!(st.peers.len(), 3);
        assert_eq!(st.peers[0].path, PathKind::Direct);
        assert_eq!(st.peers[0].device.as_ref().unwrap().as_str(), "b2-7f3a");
        assert!(matches!(st.peers[1].path, PathKind::Member { .. }));
        assert_eq!(st.peers[2].path, PathKind::Fallback);
        assert_eq!(summarize(&st), Some(PathKind::Direct));
    }
}
