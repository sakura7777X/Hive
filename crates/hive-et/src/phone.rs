//! The config file a phone imports into the official EasyTier app (D-27).
//!
//! The app (1.3.0, core v2.6.4) reads the same TOML as `easytier-core`. Without a
//! `network_secret` and with secure mode on, it takes `local_private_key` as a pass card
//! (EasyTier-iOS `ProfileModels.swift`, `NetworkProfile.init(from:)`), which is what
//! `easytier-core --credential` does. Unlike our own nodes the card is *in* the text:
//! whoever has the file can join, so it is shown once and stored nowhere.

use std::fmt::Write as _;

use hive_proto::net::BootstrapPeer;
use zeroize::Zeroizing;

use crate::EtError;
use crate::config::{is_network_name, q, q_list, subnet_of};

#[derive(Clone, Copy)]
pub struct PhoneNode<'a> {
    /// EasyTier hostname: the phone's id, so the other devices' reports name it.
    pub hostname: &'a str,
    pub network_name: &'a str,
    /// With prefix, e.g. `10.88.0.9/24`.
    pub ipv4: &'a str,
    pub peers: &'a [BootstrapPeer],
    pub card: &'a str,
}

pub fn render(p: &PhoneNode) -> Result<Zeroizing<String>, EtError> {
    let invalid = |what: &str| EtError::InvalidAssignment(what.into());
    if !is_network_name(p.network_name) {
        return Err(invalid("network name must be [A-Za-z0-9_-]"));
    }
    if p.card.is_empty() {
        return Err(invalid("a phone joins with a pass card"));
    }
    let net = subnet_of(p.ipv4).ok_or_else(|| invalid("ipv4 must be an address with a prefix"))?;
    let mut t = Zeroizing::new(String::new());
    let _ = writeln!(t, "instance_name = \"hive\"");
    let _ = writeln!(t, "hostname = {}", q(p.hostname));
    let _ = writeln!(t, "ipv4 = {}", q(p.ipv4));
    // Only our own subnet goes through the VPN; everything else stays on Wi-Fi or mobile data.
    let _ = writeln!(t, "routes = {}", q_list([net]));
    let _ = writeln!(t, "listeners = []");
    let _ = writeln!(t, "\n[network_identity]");
    let _ = writeln!(t, "network_name = {}", q(p.network_name));
    for peer in p.peers {
        let _ = writeln!(t, "\n[[peer]]");
        let _ = writeln!(t, "uri = {}", q(&peer.uri));
        if let Some(k) = &peer.public_key {
            let _ = writeln!(t, "peer_public_key = {}", q(k));
        }
    }
    let _ = writeln!(t, "\n[secure_mode]");
    let _ = writeln!(t, "enabled = true");
    let _ = writeln!(t, "local_private_key = {}", q(p.card));
    let _ = writeln!(t, "\n[flags]");
    let _ = writeln!(t, "private_mode = true");
    let _ = writeln!(t, "disable_upnp = true");
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_app_sees_a_pass_card_and_only_our_subnet() {
        let peers = [BootstrapPeer {
            uri: "tcp://hive.example.com:11010".into(),
            public_key: None,
        }];
        let node = PhoneNode {
            hostname: "phone-1a2b",
            network_name: "hv-7Qm2xK9pLa",
            ipv4: "10.88.0.9/24",
            peers: &peers,
            card: "Q1JFRA==",
        };
        let t: toml::Table = render(&node).unwrap().parse().unwrap();
        assert_eq!(t["hostname"].as_str(), Some("phone-1a2b"));
        assert_eq!(t["ipv4"].as_str(), Some("10.88.0.9/24"));
        assert_eq!(t["routes"][0].as_str(), Some("10.88.0.0/24"));
        assert_eq!(
            t["peer"][0]["uri"].as_str(),
            Some("tcp://hive.example.com:11010")
        );
        assert_eq!(t["secure_mode"]["enabled"].as_bool(), Some(true));
        assert_eq!(
            t["secure_mode"]["local_private_key"].as_str(),
            Some("Q1JFRA==")
        );
        // With a password the app would not treat the key as a card.
        assert!(t["network_identity"].get("network_secret").is_none());
        // The app would otherwise ask the network for an address.
        assert!(t.get("dhcp").is_none());
        for bad in [
            PhoneNode {
                network_name: "a b",
                ..node
            },
            PhoneNode {
                ipv4: "10.88.0.9",
                ..node
            },
            PhoneNode { card: "", ..node },
        ] {
            assert!(render(&bad).is_err());
        }
    }
}
