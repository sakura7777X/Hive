//! EasyTier peer/route rows → `hive_proto::heartbeat::NetStatus`.
//!
//! We set every node's EasyTier hostname to its device id, so peers map to devices
//! without a lookup. Relays are recognised by name (EasyTier v2.6.4 source):
//! - a public (shared) node shows up in our route table as `PublicServer_<its hostname>`
//!   (`peers/mod.rs` `PUBLIC_SERVER_HOSTNAME_PREFIX`);
//! - our standby relay is the member called [`RELAY_HOSTNAME`] on the main network, and
//!   `PublicServer_hive-relay` on private lines (it serves those as a shared node);
//! - a route's next hop is `DIRECT` for neighbours (`path_len` 1).

use std::collections::HashMap;

use hive_proto::DeviceId;
use hive_proto::heartbeat::{NetStatus, NodeStatus, PeerLink};
use hive_proto::net::PathKind;

use crate::cli::{ConnectorRow, PeerRow, RouteRow};
use crate::config::RELAY_HOSTNAME;

/// How EasyTier v2.6.4 names public (shared) nodes in a network's route table.
pub const PUBLIC_NODE_PREFIX: &str = "PublicServer_";

/// Context to classify paths.
#[derive(Clone, Debug, Default)]
pub struct PathHints {
    /// EasyTier hostname of our VPS's main node (it never carries data; a path through
    /// it can only be a black hole, so it counts as "through the fallback").
    pub vps_hostname: Option<String>,
    /// Open tunnel `remote_addr` URLs by EasyTier hostname (from `-v peer list`), used to
    /// match a public relay's hostname back to the address in `connector list`.
    pub peer_remotes: HashMap<String, Vec<String>>,
}

/// Whether any route goes through a public relay hop (so `-v peer list` is worth querying).
pub fn has_public_relay_hop(routes: &[RouteRow], vps_hostname: Option<&str>) -> bool {
    let hints = PathHints {
        vps_hostname: vps_hostname.map(String::from),
        peer_remotes: HashMap::new(),
    };
    routes.iter().any(|r| {
        r.path_len >= 2
            && r.next_hop_hostname
                .as_deref()
                .is_some_and(|hop| matches!(kind_of(hop, &hints), NodeKind::Public(_)))
    })
}

/// What kind of node a hostname in the route table is.
#[derive(Debug, PartialEq, Eq)]
enum NodeKind {
    /// A Hive device (hostname = device id) or something we don't know.
    Member,
    /// A public node; the name without the prefix.
    Public(String),
    /// Our standby relay (a member on the main network, a shared node on private lines).
    Standby,
    /// The VPS's main node seen as a shared node on a private line: it only passes control
    /// traffic, so it is not a usable relay.
    VpsShared,
}

fn kind_of(hostname: &str, hints: &PathHints) -> NodeKind {
    match hostname.strip_prefix(PUBLIC_NODE_PREFIX) {
        None if hostname == RELAY_HOSTNAME => NodeKind::Standby,
        None => NodeKind::Member,
        Some(b) if b == RELAY_HOSTNAME => NodeKind::Standby,
        Some(b) if hints.vps_hostname.as_deref() == Some(b) => NodeKind::VpsShared,
        Some(b) => NodeKind::Public(b.to_string()),
    }
}

/// Build the status of one network from `peer list` + `route list` (+ `connector list`).
pub fn net_status(
    id: &str,
    running: bool,
    my_ipv4: Option<String>,
    peers: &[PeerRow],
    routes: &[RouteRow],
    connectors: &[ConnectorRow],
    hints: &PathHints,
) -> NetStatus {
    // A neighbour counts only while there is a live connection to it: after a drop, v2.6.4
    // keeps the route row ("PublicServer_p1 len=1 DIRECT") while the connector is still
    // reconnecting, and `peer list` shows no tunnel protocol (lab, bug 4).
    let live = |host: &str| {
        peers
            .iter()
            .any(|p| p.hostname == host && p.tunnel_proto.is_some())
    };
    let mut links = Vec::new();
    let mut relays = Vec::new();
    for r in routes {
        if r.path_len == 0 {
            continue; // our own row
        }
        match kind_of(&r.hostname, hints) {
            NodeKind::Member => {}
            NodeKind::Public(name) => {
                if r.path_len == 1 && live(&r.hostname) {
                    relays.push(name);
                }
                continue;
            }
            NodeKind::Standby => {
                if r.path_len == 1 && live(&r.hostname) {
                    relays.push(RELAY_HOSTNAME.to_string());
                }
                continue;
            }
            NodeKind::VpsShared => continue,
        }
        let peer = peers.iter().find(|p| p.hostname == r.hostname);
        // The first hop must be a live connection, or the route is a leftover.
        let first_hop = match (&r.next_hop_hostname, r.path_len) {
            (Some(hop), 2..) => hop.as_str(),
            _ => r.hostname.as_str(),
        };
        let path = if live(first_hop) {
            classify(r, connectors, hints)
        } else {
            PathKind::Unreachable
        };
        links.push(PeerLink {
            device: DeviceId::parse(&r.hostname).ok(),
            ipv4: r.ipv4.clone(),
            path,
            // `peer list` latency is real only for neighbours; for relayed peers v2.6.4
            // shows placeholders like 501 / 1000 ms (lab §3), so use the route's estimate.
            latency_ms: if r.path_len <= 1 {
                peer.and_then(|p| p.latency_ms).or(r.path_latency_ms)
            } else {
                r.path_latency_ms
            }
            .map(|x| x.round().max(0.0) as u32),
            loss_pct: peer.and_then(|p| p.loss_rate).map(|x| x as f32),
        });
    }
    relays.sort();
    relays.dedup();
    NetStatus {
        id: id.to_string(),
        running,
        ipv4: my_ipv4,
        peers: links,
        nodes: connectors
            .iter()
            .map(|c| NodeStatus {
                uri: c.url.clone(),
                up: c.connected,
                latency_ms: None,
            })
            .collect(),
        relays,
        // The agent knows which assignment this is; EasyTier does not.
        generation: None,
    }
}

fn resolve_relay_uri(hop: &str, connectors: &[ConnectorRow], hints: &PathHints) -> Option<String> {
    let remotes = hints.peer_remotes.get(hop)?;
    remotes.iter().find_map(|remote| {
        connectors
            .iter()
            .find(|c| c.url == *remote)
            .map(|c| c.url.clone())
    })
}

fn classify(r: &RouteRow, connectors: &[ConnectorRow], hints: &PathHints) -> PathKind {
    let hop = match (&r.next_hop_hostname, r.path_len) {
        (None, _) | (_, 0 | 1) => return PathKind::Direct,
        (Some(hop), _) => hop,
    };
    // The VPS's main node never carries data (`disable_relay_data`): EasyTier still routes
    // through it when it is the only way, and drops the packets (lab §7). That is no path.
    if hints.vps_hostname.as_deref() == Some(hop.as_str()) {
        return PathKind::Unreachable;
    }
    match kind_of(hop, hints) {
        NodeKind::Standby => PathKind::Fallback,
        NodeKind::VpsShared => PathKind::Unreachable,
        NodeKind::Public(node) => PathKind::PublicRelay {
            node,
            uri: resolve_relay_uri(hop, connectors, hints),
        },
        NodeKind::Member => PathKind::Member {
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
            ipv4: (!host.starts_with(PUBLIC_NODE_PREFIX) && host != RELAY_HOSTNAME)
                .then(|| format!("10.88.0.{}", host.len())),
            hostname: host.into(),
            next_hop_ipv4: hop.map(|_| "10.88.0.99".into()),
            next_hop_hostname: hop.map(String::from),
            path_len: len,
            path_latency_ms: Some(20.0),
        }
    }

    fn live(host: &str) -> PeerRow {
        PeerRow {
            peer_id: "1".into(),
            ipv4: None,
            hostname: host.into(),
            cost: "p2p".into(),
            latency_ms: Some(3.0),
            loss_rate: None,
            rx_bytes: None,
            tx_bytes: None,
            tunnel_proto: Some("tcp".into()),
            version: None,
        }
    }

    #[test]
    fn leftover_routes_without_a_live_connection_do_not_count() {
        let hints = PathHints::default();
        let routes = vec![
            route("PublicServer_p1", None, 1),
            route("b2-7f3a", Some("PublicServer_p1"), 2),
            route("x1-0001", None, 1),
        ];
        // p1's connector is reconnecting: no tunnel; x1 is a live neighbour.
        let mut stale = live("PublicServer_p1");
        stale.tunnel_proto = None;
        let st = net_status(
            "main",
            true,
            None,
            &[stale, live("x1-0001")],
            &routes,
            &[],
            &hints,
        );
        assert!(st.relays.is_empty(), "not hanging on p1 any more");
        assert_eq!(st.peers[0].path, PathKind::Unreachable, "via a dead p1");
        assert_eq!(st.peers[1].path, PathKind::Direct);
    }

    #[test]
    fn classifies_paths_and_lists_relays() {
        let hints = PathHints {
            vps_hostname: Some("s1-0001".into()),
            ..Default::default()
        };
        let routes = vec![
            route("me-0001", None, 0),
            route("b2-7f3a", None, 1),
            route("d1-0001", Some("b2-7f3a"), 2),
            route("x1-0001", Some("hive-relay"), 2),
            route("a1-0001", Some("PublicServer_node-cn-1"), 2),
            route("x2-0001", Some("s1-0001"), 2),
            route("PublicServer_node-cn-1", None, 1),
            route("PublicServer_node-far", Some("b2-7f3a"), 2),
            route("hive-relay", None, 1),
        ];
        let conns = vec![ConnectorRow {
            url: "tcp://public.example:11010".into(),
            connected: true,
        }];
        let peers: Vec<PeerRow> = ["b2-7f3a", "hive-relay", "PublicServer_node-cn-1", "s1-0001"]
            .into_iter()
            .map(live)
            .collect();
        let st = net_status(
            "main",
            true,
            Some("10.88.0.7".into()),
            &peers,
            &routes,
            &conns,
            &hints,
        );
        let paths: Vec<_> = st.peers.iter().map(|l| l.path.clone()).collect();
        assert_eq!(st.peers.len(), 5, "relay nodes are not devices: {paths:?}");
        assert_eq!(paths[0], PathKind::Direct);
        assert_eq!(st.peers[0].device.as_ref().unwrap().as_str(), "b2-7f3a");
        assert!(matches!(paths[1], PathKind::Member { .. }));
        assert_eq!(paths[2], PathKind::Fallback);
        assert_eq!(
            paths[3],
            PathKind::PublicRelay {
                node: "node-cn-1".into(),
                uri: None,
            }
        );
        assert_eq!(
            paths[4],
            PathKind::Unreachable,
            "the VPS main node never carries data"
        );
        assert_eq!(st.relays, vec!["hive-relay", "node-cn-1"]);
        assert!(st.nodes[0].up);
        assert_eq!(summarize(&st), Some(PathKind::Direct));
    }

    #[test]
    fn private_line_sees_our_nodes_as_shared_nodes() {
        let hints = PathHints {
            vps_hostname: Some("s1-0001".into()),
            ..Default::default()
        };
        let routes = vec![
            route("c7-ab12", Some("PublicServer_hive-relay"), 2),
            route("c8-cd34", Some("PublicServer_s1-0001"), 2),
            route("PublicServer_hive-relay", None, 1),
            route("PublicServer_s1-0001", None, 1),
        ];
        let peers: Vec<PeerRow> = ["PublicServer_hive-relay", "PublicServer_s1-0001"]
            .into_iter()
            .map(live)
            .collect();
        let st = net_status("cline:c7-ab12", true, None, &peers, &routes, &[], &hints);
        assert_eq!(st.peers.len(), 2);
        assert_eq!(st.peers[0].path, PathKind::Fallback);
        assert_eq!(st.peers[1].path, PathKind::Unreachable, "control only");
        // The VPS main node never carries data, so it is not a usable relay.
        assert_eq!(st.relays, vec!["hive-relay"]);
    }

    #[test]
    fn public_relay_uri_resolves_from_verbose_peers_and_connectors() {
        use crate::cli::{parse_connectors, parse_peer_remotes, parse_peers, parse_routes};
        use serde_json::json;

        let peers = parse_peers(&json!([
            {"ipv4": "10.88.0.2", "hostname": "dev-0001", "cost": "Local", "lat_ms": "-", "tunnel_proto": "-", "id": "1"},
            {"ipv4": "", "hostname": "PublicServer_relay-east_server", "cost": "p2p", "lat_ms": "120.5", "tunnel_proto": "tcp", "id": "2"},
            {"ipv4": "", "hostname": "PublicServer_relay-unknown", "cost": "p2p", "lat_ms": "180.0", "tunnel_proto": "tcp", "id": "3"},
            {"ipv4": "10.88.0.3", "hostname": "dev-0003", "cost": "relay(2)", "lat_ms": "501.0", "tunnel_proto": "-", "id": "4"},
            {"ipv4": "10.88.0.4", "hostname": "dev-0004", "cost": "relay(2)", "lat_ms": "501.0", "tunnel_proto": "-", "id": "5"}
        ]))
        .unwrap();
        let routes = parse_routes(&json!([
            {"ipv4": "10.88.0.2/24", "hostname": "dev-0001", "next_hop_ipv4": "-", "next_hop_hostname": "Local", "path_len": 0, "path_latency": 0},
            {"ipv4": "", "hostname": "PublicServer_relay-east_server", "next_hop_ipv4": "DIRECT", "next_hop_hostname": "DIRECT", "path_len": 1, "path_latency": 120},
            {"ipv4": "", "hostname": "PublicServer_relay-unknown", "next_hop_ipv4": "DIRECT", "next_hop_hostname": "DIRECT", "path_len": 1, "path_latency": 180},
            {"ipv4": "10.88.0.3/24", "hostname": "dev-0003", "next_hop_ipv4": "", "next_hop_hostname": "PublicServer_relay-east_server", "path_len": 2, "path_latency": 210},
            {"ipv4": "10.88.0.4/24", "hostname": "dev-0004", "next_hop_ipv4": "", "next_hop_hostname": "PublicServer_relay-unknown", "path_len": 2, "path_latency": 260}
        ]))
        .unwrap();
        let connectors = parse_connectors(&json!([
            {"url": {"url": "tcp://vps.example:11010"}, "status": 0},
            {"url": {"url": "tcp://relay-east.example:11010"}, "status": 0}
        ]))
        .unwrap();
        let peer_remotes = parse_peer_remotes(&json!([
            {
                "route": {"hostname": "PublicServer_relay-east_server"},
                "peer": {
                    "conns": [{
                        "tunnel": {
                            "tunnel_type": "tcp",
                            "local_addr": {"url": "tcp://192.0.2.2:41000"},
                            "remote_addr": {"url": "tcp://relay-east.example:11010"},
                            "resolved_remote_addr": {"url": "tcp://198.51.100.20:11010"}
                        },
                        "is_client": true,
                        "is_closed": false
                    }]
                }
            },
            {
                "route": {"hostname": "PublicServer_relay-unknown"},
                "peer": {
                    "conns": [{
                        "tunnel": {
                            "tunnel_type": "tcp",
                            "remote_addr": {"url": "tcp://203.0.113.99:55123"}
                        },
                        "is_client": false,
                        "is_closed": false
                    }]
                }
            }
        ]))
        .unwrap();

        assert!(has_public_relay_hop(&routes, Some("vps-0001")));
        assert!(!has_public_relay_hop(
            &[
                route("b2-7f3a", None, 1),
                route("x1-0001", Some("hive-relay"), 2),
                route("c7-ab12", Some("PublicServer_vps-0001"), 2),
            ],
            Some("vps-0001"),
        ));

        let hints = PathHints {
            vps_hostname: Some("vps-0001".into()),
            peer_remotes,
        };
        let st = net_status(
            "main",
            true,
            Some("10.88.0.2".into()),
            &peers,
            &routes,
            &connectors,
            &hints,
        );
        assert_eq!(st.peers.len(), 2);
        assert_eq!(
            st.peers[0].path,
            PathKind::PublicRelay {
                node: "relay-east_server".into(),
                uri: Some("tcp://relay-east.example:11010".into()),
            }
        );
        assert_eq!(
            st.peers[1].path,
            PathKind::PublicRelay {
                node: "relay-unknown".into(),
                uri: None,
            }
        );
    }
}
