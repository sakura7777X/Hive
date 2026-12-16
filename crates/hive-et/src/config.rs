//! NetworkAssignment + local options → EasyTier TOML (v2.6.4) and environment variables.
//!
//! Rules from the lab (`docs/findings/easytier-lab.md` §13–14):
//! - Secrets never go into files: secret holders use `network_secret = "${VAR}"` placeholders,
//!   credential members get `ET_CREDENTIAL` in the environment (only one per process).
//! - Every risky default is written explicitly: listeners, UPnP, SOCKS5 bound to 127.0.0.1.
//! - Inbound road traffic reaches only the agent's peer port, plus the extra ports the
//!   device opened itself on the main network (decisions D-19, D-24; TUN nodes too, lab
//!   `docs/findings/shared-secret-netns.md` X6).
//! - Every network with an address accepts routes only for its own subnet (`routes`):
//!   anyone holding a plain-mode secret could otherwise announce subnets and pull other
//!   members' traffic to itself (lab X1).

use std::fmt::Write as _;
use std::path::PathBuf;

use hive_proto::net::{NetKind, NetworkAssignment, OWN_GROUP, OpenPorts, RelayData, RoadAuth};
use zeroize::Zeroizing;

use crate::EtError;

/// EasyTier hostname of the VPS's standby relay node (decision D-07, revised). Paths whose
/// next hop is this node are "through the fallback".
pub const RELAY_HOSTNAME: &str = "hive-relay";

/// The secure-mode key pair of a node that holds the network secret (standard base64).
///
/// EasyTier v2.6.4 completes `[secure_mode]` with a random key pair only for command-line
/// options (`--secure-mode`, `--credential`); a TOML file with just `enabled = true` keeps
/// both keys empty and every connection fails with "local private key is not set"
/// (`docs/findings/easytier-netns-lab.md` §2.1). So we write both keys ourselves.
#[derive(Clone, PartialEq, Eq)]
pub struct SecureKey {
    pub private_b64: Zeroizing<String>,
    pub public_b64: String,
}

impl std::fmt::Debug for SecureKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecureKey")
            .field("public_b64", &self.public_b64)
            .finish_non_exhaustive()
    }
}

/// Per-device options that are not part of the assignment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeOptions {
    /// EasyTier hostname; we use the device id so peers map to devices directly.
    pub hostname: String,
    /// Run without a virtual adapter (containers without root).
    pub no_tun: bool,
    /// No-TUN nodes reach peers through a local SOCKS5 proxy (bound to 127.0.0.1), one per
    /// network: [`socks5_port`] of this base (the agent's peer port) and the network's address.
    pub socks5_base: Option<u16>,
    /// Inbound TCP ports the road may reach. `None` = EasyTier default (all).
    pub tcp_whitelist: Option<Vec<u16>>,
    /// Inbound UDP ports the road may reach. `None` = EasyTier default (all).
    pub udp_whitelist: Option<Vec<u16>>,
    /// Extra ports the device opened on the main network (its local settings, D-24); added
    /// to the whitelists of the main network only, never to private lines.
    pub open: OpenPorts,
    /// Keep EasyTier from opening router ports via UPnP / NAT-PMP (default true).
    pub disable_upnp: bool,
    /// `None` = EasyTier default (true). Loopback lab setups need `Some(false)`.
    pub bind_device: Option<bool>,
    /// Where a management node keeps issued credentials (contains private keys: protect it).
    pub credential_file: Option<PathBuf>,
    /// Force everything through relays (tests only).
    pub disable_p2p: bool,
    /// `None` = EasyTier's default STUN servers; `Some(vec![])` = none.
    pub stun_servers: Option<Vec<String>>,
    /// Key pair for networks this node joins with the secret in secure mode (required there).
    pub secure_key: Option<SecureKey>,
}

impl NodeOptions {
    /// Sensible defaults for a device with id `hostname`, peer API on `peer_port`.
    pub fn new(hostname: impl Into<String>, no_tun: bool, peer_port: u16) -> Self {
        Self {
            hostname: hostname.into(),
            no_tun,
            socks5_base: no_tun.then_some(peer_port),
            // D-19, D-24: the road reaches the agent and nothing else, with or without TUN
            // (no-TUN nodes would expose every localhost service; TUN nodes every service
            // listening on all addresses).
            tcp_whitelist: Some(vec![peer_port]),
            // Port 9 (discard) effectively closes UDP while keeping the list non-empty.
            udp_whitelist: Some(vec![9]),
            open: OpenPorts::default(),
            disable_upnp: true,
            bind_device: None,
            credential_file: None,
            disable_p2p: false,
            stun_servers: None,
            secure_key: None,
        }
    }

    /// The standby relay: no adapter, no address, nothing local to reach, no SOCKS5.
    /// `bind_device = false` because it meets the VPS's main node over loopback.
    pub fn relay() -> Self {
        Self {
            hostname: RELAY_HOSTNAME.into(),
            no_tun: true,
            socks5_base: None,
            tcp_whitelist: None,
            udp_whitelist: None,
            open: OpenPorts::default(),
            disable_upnp: true,
            bind_device: Some(false),
            credential_file: None,
            disable_p2p: false,
            stun_servers: None,
            secure_key: None,
        }
    }
}

/// The local SOCKS5 port through which a no-TUN device reaches the network that `ipv4`
/// belongs to (lab §6.5). Each EasyTier instance runs its own proxy, so a B's private lines
/// (10.89.<slot>.0/29) get `peer_port + 100 + slot`; the main network gets `peer_port + 3`.
/// The renderer (with the network's own address) and the agent's peer client (with the
/// destination's address) both use this, so they always agree (review F-21, F-30).
pub fn socks5_port(peer_port: u16, ipv4: &str) -> u16 {
    let ip = ipv4.split('/').next().unwrap_or_default();
    match ip.parse::<std::net::Ipv4Addr>().map(|a| a.octets()) {
        Ok([10, 89, slot, _]) => peer_port.saturating_add(100 + u16::from(slot)),
        _ => peer_port.saturating_add(3),
    }
}

/// One network ready to be written and started.
#[derive(Clone, PartialEq, Eq)]
pub struct RenderedNetwork {
    /// Assignment id (`main`, `cline:<c>`).
    pub id: String,
    /// EasyTier instance name (used with `easytier-cli -n`).
    pub instance_name: String,
    pub network_name: String,
    pub file_name: String,
    pub toml: String,
    /// Environment the process needs (secret values). Never log these.
    pub env: Vec<(String, Zeroizing<String>)>,
    /// When this network joins with a credential: the process must also get
    /// `--network-name <network_name>` and `ET_CREDENTIAL`.
    pub uses_credential: bool,
}

impl std::fmt::Debug for RenderedNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RenderedNetwork")
            .field("id", &self.id)
            .field("instance_name", &self.instance_name)
            // Unknown to revoked devices; keep it out of logs (D-24).
            .field("network_name", &"<redacted>")
            .field("file_name", &self.file_name)
            .field(
                "env_keys",
                &self.env.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
            )
            .field("uses_credential", &self.uses_credential)
            .finish()
    }
}

/// `main` → `main`, `cline:c7-ab12` → `cline-c7-ab12`.
pub fn instance_name_for(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

fn env_key(prefix: &str, instance: &str) -> String {
    let up: String = instance
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("{prefix}_{up}")
}

/// TOML basic string with escaping.
pub(crate) fn q(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub(crate) fn q_list<I: IntoIterator<Item = String>>(items: I) -> String {
    let v: Vec<String> = items.into_iter().map(|s| q(&s)).collect();
    format!("[{}]", v.join(", "))
}

/// File name of the credential file of `instance` at `generation`, next to the configured
/// `credential_file`: `credentials.json` / `credentials-<instance>.json` for generation 0
/// (as before D-24), `credentials-g<n>.json` / `credentials-<instance>-g<n>.json` after.
pub fn credential_file_name(instance: &str, generation: u64) -> String {
    match (instance == "main", generation) {
        (true, 0) => "credentials.json".into(),
        (false, 0) => format!("credentials-{instance}.json"),
        (true, g) => format!("credentials-g{g}.json"),
        (false, g) => format!("credentials-{instance}-g{g}.json"),
    }
}

/// `10.88.0.5/24` → `10.88.0.0/24`.
pub(crate) fn subnet_of(ipv4: &str) -> Option<String> {
    let (ip, len) = ipv4.split_once('/')?;
    let ip: std::net::Ipv4Addr = ip.parse().ok()?;
    let len: u32 = len.parse().ok().filter(|l| *l <= 32)?;
    let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
    Some(format!(
        "{}/{len}",
        std::net::Ipv4Addr::from(u32::from(ip) & mask)
    ))
}

/// `base` plus `extra`, sorted, without duplicates.
fn ports(base: &[u16], extra: &[u16]) -> Vec<u16> {
    let mut v: Vec<u16> = base.iter().chain(extra).copied().collect();
    v.sort_unstable();
    v.dedup();
    v
}

pub(crate) fn is_network_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn is_placeholder_safe(secret: &str) -> bool {
    !secret.is_empty() && secret.chars().all(|c| c.is_ascii_alphanumeric())
}

/// Render one assignment.
pub fn render(a: &NetworkAssignment, o: &NodeOptions) -> Result<RenderedNetwork, EtError> {
    if !is_network_name(&a.network_name) {
        return Err(EtError::InvalidAssignment(
            "network name must be [A-Za-z0-9_-]".into(),
        ));
    }
    let relay = a.kind == NetKind::Relay;
    if relay {
        if !a.ipv4.is_empty() || matches!(a.auth, RoadAuth::Credential { .. }) {
            return Err(EtError::InvalidAssignment(
                "the standby relay has no address and holds the network secret".into(),
            ));
        }
    } else if a.ipv4.parse::<std::net::Ipv4Addr>().is_ok() || !a.ipv4.contains('/') {
        return Err(EtError::InvalidAssignment(
            "ipv4 must include a prefix, e.g. 10.88.0.5/24".into(),
        ));
    }
    let instance = instance_name_for(&a.id);
    let mut env: Vec<(String, Zeroizing<String>)> = Vec::new();
    let mut t = String::new();

    // ---- top-level keys (must come before any table)
    // No revision here: the supervisor restarts EasyTier whenever the rendered text changes,
    // and a new revision with the same settings must not do that (review F-02).
    let _ = writeln!(
        t,
        "# Generated by hive-et for assignment {:?}. Do not edit.",
        a.id
    );
    let _ = writeln!(t, "instance_name = {}", q(&instance));
    let _ = writeln!(t, "hostname = {}", q(&o.hostname));
    if !relay {
        let _ = writeln!(t, "ipv4 = {}", q(&a.ipv4));
        // Only our own subnet: routes other members announce are ignored (lab X1).
        let net = subnet_of(&a.ipv4).ok_or_else(|| {
            EtError::InvalidAssignment("ipv4 must be an address with a prefix".into())
        })?;
        let _ = writeln!(t, "routes = {}", q_list([net]));
    }
    let _ = writeln!(t, "dhcp = false");
    let _ = writeln!(t, "listeners = {}", q_list(a.listeners.iter().cloned()));
    if let Some(base) = o.socks5_base.filter(|_| !relay) {
        let p = socks5_port(base, &a.ipv4);
        let _ = writeln!(
            t,
            "socks5_proxy = {}",
            q(&format!("socks5://127.0.0.1:{p}"))
        );
    }
    let main = a.kind == NetKind::Main;
    let none = OpenPorts::default();
    let open = if main { &o.open } else { &none };
    if let Some(w) = &o.tcp_whitelist {
        let _ = writeln!(
            t,
            "tcp_whitelist = {}",
            q_list(ports(w, &open.tcp).iter().map(|p| p.to_string()))
        );
    }
    if let Some(w) = &o.udp_whitelist {
        let _ = writeln!(
            t,
            "udp_whitelist = {}",
            q_list(ports(w, &open.udp).iter().map(|p| p.to_string()))
        );
    }
    if let Some(s) = &o.stun_servers {
        let _ = writeln!(t, "stun_servers = {}", q_list(s.iter().cloned()));
    }
    // Only a secure-mode secret holder issues cards and keeps a credential file.
    let admin = a.issues_credentials();
    if admin && let Some(cf) = &o.credential_file {
        // One file per network: each instance keeps its own issued credentials, and
        // several management instances in one process must not overwrite each other's.
        // One file per rekey generation too: a pass card is not bound to the network
        // name, so a new network must start with an empty file or the old cards still
        // work there (lab: docs/findings/shared-secret-netns.md X4). Removing the old
        // files is the agent's job ([`credential_file_name`]).
        let file = cf.with_file_name(credential_file_name(&instance, a.generation));
        let _ = writeln!(t, "credential_file = {}", q(&file.to_string_lossy()));
    }

    // ---- identity
    let _ = writeln!(t, "\n[network_identity]");
    let _ = writeln!(t, "network_name = {}", q(&a.network_name));
    let uses_credential = match &a.auth {
        RoadAuth::Secret { network_secret } => {
            if !is_placeholder_safe(network_secret) {
                return Err(EtError::InvalidAssignment(
                    "network secret must be alphanumeric (EasyTier expands $ in configs)".into(),
                ));
            }
            let key = env_key("HIVE_ET_SECRET", &instance);
            let _ = writeln!(t, "network_secret = {}", q(&format!("${{{key}}}")));
            env.push((key, Zeroizing::new(network_secret.clone())));
            false
        }
        RoadAuth::Credential { credential } => {
            if !a.secure_mode {
                return Err(EtError::InvalidAssignment(
                    "credentials require secure mode".into(),
                ));
            }
            env.push(("ET_CREDENTIAL".into(), Zeroizing::new(credential.clone())));
            true
        }
    };

    // ---- bootstrap peers (the same list for every member, decision D-02)
    for p in &a.peers {
        let _ = writeln!(t, "\n[[peer]]");
        let _ = writeln!(t, "uri = {}", q(&p.uri));
        if let Some(k) = &p.public_key {
            let _ = writeln!(t, "peer_public_key = {}", q(k));
        }
    }

    // ---- secure mode (credential members get it from ET_CREDENTIAL instead)
    if a.secure_mode && admin {
        let Some(k) = &o.secure_key else {
            return Err(EtError::InvalidAssignment(
                "secure mode with the network secret needs a key pair (EasyTier v2.6.4 does not generate one from TOML)".into(),
            ));
        };
        let key = env_key("HIVE_ET_KEY", &instance);
        let _ = writeln!(t, "\n[secure_mode]");
        let _ = writeln!(t, "enabled = true");
        let _ = writeln!(t, "local_private_key = {}", q(&format!("${{{key}}}")));
        let _ = writeln!(t, "local_public_key = {}", q(&k.public_b64));
        env.push((key, k.private_b64.clone()));
    }

    // ---- flags
    let _ = writeln!(t, "\n[flags]");
    let _ = writeln!(t, "no_tun = {}", o.no_tun || relay);
    // Windows: a fixed adapter name per network. EasyTier names its firewall rules after the
    // adapter and replaces same-named rules on start, but removes them only on a clean exit;
    // with its random default name every service restart or killed process left 8 more rules
    // behind (found on the real network). macOS needs `utunN` names, and on Linux the
    // adapter disappears with the process, so they keep EasyTier's default.
    if cfg!(windows) && !(o.no_tun || relay) {
        let _ = writeln!(t, "dev_name = {}", q(&format!("hive-{instance}")));
    }
    let _ = writeln!(t, "private_mode = {}", a.private_mode);
    let _ = writeln!(t, "disable_upnp = {}", o.disable_upnp);
    if a.relay_data == RelayData::ControlOnly {
        let _ = writeln!(t, "disable_relay_data = true");
    }
    if let Some(wl) = &a.relay_network_whitelist {
        for n in wl {
            if !n
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return Err(EtError::InvalidAssignment(
                    "whitelist names must be exact network names".into(),
                ));
            }
        }
        let _ = writeln!(t, "relay_network_whitelist = {}", q(&wl.join(" ")));
        let _ = writeln!(t, "relay_all_peer_rpc = true");
    }
    if let Some(b) = o.bind_device {
        let _ = writeln!(t, "bind_device = {b}");
    }
    if o.disable_p2p {
        let _ = writeln!(t, "disable_p2p = true");
    }

    // ---- owner-only ports (D-27): EasyTier places user chains before its whitelist chain
    if main && a.secure_mode && (!open.own_tcp.is_empty() || !open.own_udp.is_empty()) {
        let _ = writeln!(t, "\n[[acl.acl_v1.chains]]");
        let _ = writeln!(t, "name = \"hive_own\"");
        let _ = writeln!(t, "chain_type = 1");
        let _ = writeln!(t, "enabled = true");
        let _ = writeln!(t, "default_action = 1");
        if !open.own_tcp.is_empty() {
            let _ = writeln!(t, "\n[[acl.acl_v1.chains.rules]]");
            let _ = writeln!(t, "name = \"own_tcp\"");
            let _ = writeln!(t, "priority = 2000");
            let _ = writeln!(t, "enabled = true");
            let _ = writeln!(t, "protocol = 1");
            let _ = writeln!(
                t,
                "ports = {}",
                q_list(open.own_tcp.iter().map(ToString::to_string))
            );
            let _ = writeln!(t, "source_groups = {}", q_list([OWN_GROUP.to_string()]));
            let _ = writeln!(t, "action = 1");
            let _ = writeln!(t, "stateful = true");
        }
        if !open.own_udp.is_empty() {
            let _ = writeln!(t, "\n[[acl.acl_v1.chains.rules]]");
            let _ = writeln!(t, "name = \"own_udp\"");
            let _ = writeln!(t, "priority = 2000");
            let _ = writeln!(t, "enabled = true");
            let _ = writeln!(t, "protocol = 2");
            let _ = writeln!(
                t,
                "ports = {}",
                q_list(open.own_udp.iter().map(ToString::to_string))
            );
            let _ = writeln!(t, "source_groups = {}", q_list([OWN_GROUP.to_string()]));
            let _ = writeln!(t, "action = 1");
        }
    }

    Ok(RenderedNetwork {
        id: a.id.clone(),
        file_name: format!("{instance}.toml"),
        instance_name: instance,
        network_name: a.network_name.clone(),
        toml: t,
        env,
        uses_credential,
    })
}

/// Render every assignment that should be running now (Active, Standby and Retiring all run;
/// only programs decide which one to use). At most one may use a credential per process.
pub fn render_all(
    list: &[NetworkAssignment],
    o: &NodeOptions,
) -> Result<Vec<RenderedNetwork>, EtError> {
    let mut out = Vec::new();
    for a in list {
        out.push(render(a, o)?);
    }
    if out.iter().filter(|r| r.uses_credential).count() > 1 {
        return Err(EtError::InvalidAssignment(
            "only one credential network per easytier-core process (EasyTier v2.6.4 limit)".into(),
        ));
    }
    let mut names: Vec<&str> = out.iter().map(|r| r.instance_name.as_str()).collect();
    names.sort_unstable();
    names.dedup();
    if names.len() != out.len() {
        return Err(EtError::InvalidAssignment(
            "duplicate assignment ids".into(),
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hive_proto::net::{AssignmentPhase, BootstrapPeer, NetKind};

    fn keyed(mut o: NodeOptions) -> NodeOptions {
        o.secure_key = Some(SecureKey {
            private_b64: Zeroizing::new("UFJJVktFWQ==".into()),
            public_b64: "UFVCS0VZ".into(),
        });
        o
    }

    fn main_member() -> NetworkAssignment {
        NetworkAssignment {
            id: "main".into(),
            kind: NetKind::Main,
            network_name: "hv-7Qm2xK9pLa".into(),
            auth: RoadAuth::Credential {
                credential: "Q1JFREVOVElBTA==".into(),
            },
            ipv4: "10.88.0.5/24".into(),
            peers: vec![
                BootstrapPeer {
                    uri: "tcp://public.easytier.cn:11010".into(),
                    public_key: None,
                },
                BootstrapPeer {
                    uri: "wss://hive.example.com:11012".into(),
                    public_key: Some("VlBTS0VZ".into()),
                },
            ],
            listeners: vec!["udp://0.0.0.0:11010".into()],
            relay_data: RelayData::Normal,
            private_mode: true,
            secure_mode: true,
            relay_network_whitelist: None,
            revision: 3,
            phase: AssignmentPhase::Active,
            generation: 0,
        }
    }

    #[test]
    fn member_config_keeps_secrets_out_of_the_file() {
        let r = render(&main_member(), &NodeOptions::new("b2-7f3a", false, 7443)).unwrap();
        assert!(r.uses_credential);
        assert!(
            !r.toml.contains("Q1JFREVOVElBTA"),
            "credential must not be in the file"
        );
        assert!(
            r.env
                .iter()
                .any(|(k, v)| k == "ET_CREDENTIAL" && v.as_str() == "Q1JFREVOVElBTA==")
        );
        assert!(r.toml.contains("network_name = \"hv-7Qm2xK9pLa\""));
        assert!(r.toml.contains("peer_public_key = \"VlBTS0VZ\""));
        assert!(r.toml.contains("disable_upnp = true"));
        assert!(r.toml.contains("private_mode = true"));
        assert!(!r.toml.contains("[secure_mode]"));
        assert!(
            r.toml
                .contains("tcp_whitelist = [\"7443\"]\nudp_whitelist = [\"9\"]"),
            "TUN nodes too: the road reaches only the agent (D-24)"
        );
        assert!(!format!("{r:?}").contains("Q1JFREVOVElBTA"));
        // must be valid TOML
        let parsed: toml::Table = r.toml.parse().expect("valid toml");
        assert_eq!(parsed["dhcp"].as_bool(), Some(false));
    }

    #[test]
    fn plain_secret_holders_issue_nothing() {
        // Shared admission or a private line: the secret, no secure mode.
        let mut a = main_member();
        a.auth = RoadAuth::Secret {
            network_secret: "AbC123xyz".into(),
        };
        a.secure_mode = false;
        assert!(!a.issues_credentials());
        let mut o = keyed(NodeOptions::new("x1-0001", false, 7443));
        o.credential_file = Some(PathBuf::from("/var/lib/hive/et/credentials.json"));
        let r = render(&a, &o).unwrap();
        assert!(!r.uses_credential);
        assert!(
            r.toml
                .contains("network_secret = \"${HIVE_ET_SECRET_MAIN}\"")
        );
        assert!(!r.toml.contains("AbC123xyz"));
        assert!(!r.toml.contains("[secure_mode]"));
        assert!(!r.toml.contains("credential_file"));
        assert!(!r.env.iter().any(|(k, _)| k.starts_with("HIVE_ET_KEY")));
        // A pass card needs secure mode.
        a.auth = RoadAuth::Credential {
            credential: "Q1JFREVOVElBTA==".into(),
        };
        assert!(render(&a, &o).is_err());
        // The same holder in secure mode does issue cards.
        a.auth = RoadAuth::Secret {
            network_secret: "AbC123xyz".into(),
        };
        a.secure_mode = true;
        assert!(a.issues_credentials());
        assert!(render(&a, &o).unwrap().toml.contains("credential_file"));
    }

    #[test]
    fn each_generation_starts_with_its_own_credential_file() {
        let mut a = main_member();
        a.auth = RoadAuth::Secret {
            network_secret: "AbC123xyz".into(),
        };
        let mut o = keyed(NodeOptions::new("s1-0001", true, 7443));
        o.credential_file = Some(PathBuf::from("/var/lib/hive/et/credentials.json"));
        let r = render(&a, &o).unwrap();
        assert!(r.toml.contains("credentials.json\""));
        a.generation = 4;
        let r = render(&a, &o).unwrap();
        assert!(r.toml.contains("credentials-g4.json\""));
        assert_eq!(
            credential_file_name("cline-c7", 2),
            "credentials-cline-c7-g2.json"
        );
    }

    #[test]
    fn routes_only_for_our_own_subnet() {
        let r = render(&main_member(), &NodeOptions::new("b2-7f3a", false, 7443)).unwrap();
        assert!(r.toml.contains("routes = [\"10.88.0.0/24\"]"));
        let parsed: toml::Table = r.toml.parse().expect("valid toml");
        assert!(parsed["routes"].is_array(), "a top-level key");
        let mut line = main_member();
        line.id = "cline:c7-ab12".into();
        line.kind = NetKind::CLine {
            b: hive_proto::DeviceId::parse("b2-7f3a").unwrap(),
            c: hive_proto::DeviceId::parse("c7-ab12").unwrap(),
        };
        line.ipv4 = "10.89.3.1/29".into();
        let r = render(&line, &NodeOptions::new("b2-7f3a", false, 7443)).unwrap();
        assert!(r.toml.contains("routes = [\"10.89.3.0/29\"]"));
        assert_eq!(subnet_of("10.89.3.6/29").as_deref(), Some("10.89.3.0/29"));
        assert_eq!(subnet_of("10.88.0.5"), None);
    }

    #[test]
    fn extra_ports_open_on_the_main_network_only() {
        let mut o = NodeOptions::new("x1-0001", false, 7443);
        o.open = OpenPorts {
            tcp: vec![3389, 7443],
            udp: vec![3389],
            ..Default::default()
        };
        let r = render(&main_member(), &o).unwrap();
        assert!(r.toml.contains("tcp_whitelist = [\"3389\", \"7443\"]"));
        assert!(r.toml.contains("udp_whitelist = [\"9\", \"3389\"]"));
        let mut line = main_member();
        line.id = "cline:c7-ab12".into();
        line.kind = NetKind::CLine {
            b: hive_proto::DeviceId::parse("x1-0001").unwrap(),
            c: hive_proto::DeviceId::parse("c7-ab12").unwrap(),
        };
        line.ipv4 = "10.89.3.1/29".into();
        let r = render(&line, &o).unwrap();
        assert!(
            r.toml
                .contains("tcp_whitelist = [\"7443\"]\nudp_whitelist = [\"9\"]")
        );
    }

    #[test]
    fn windows_adapters_keep_one_name_per_network() {
        let tun = |a: &NetworkAssignment| {
            let r = render(a, &NodeOptions::new("x1-0001", false, 7443)).unwrap();
            let parsed: toml::Table = r.toml.parse().expect("valid toml");
            parsed["flags"]
                .get("dev_name")
                .map(|v| v.as_str().unwrap().to_owned())
        };
        let mut line = main_member();
        line.id = "cline:c7-ab12".into();
        let (main, line) = (tun(&main_member()), tun(&line));
        if cfg!(windows) {
            assert_eq!(main.as_deref(), Some("hive-main"));
            assert_eq!(line.as_deref(), Some("hive-cline-c7-ab12"));
        } else {
            assert_eq!((main, line), (None, None));
        }
        // No adapter without TUN, so no name either.
        let r = render(&main_member(), &NodeOptions::new("x1-0001", true, 7443)).unwrap();
        assert!(!r.toml.contains("dev_name"));
    }

    #[test]
    fn admin_and_no_tun_and_vps_flags() {
        let mut a = main_member();
        a.auth = RoadAuth::Secret {
            network_secret: "AbC123xyz".into(),
        };
        a.relay_data = RelayData::ControlOnly;
        a.relay_network_whitelist = Some(vec!["hv-c1aaaa".into(), "hv-c2bbbb".into()]);
        let mut o = keyed(NodeOptions::new("s1-0001", true, 7443));
        o.credential_file = Some(PathBuf::from("/var/lib/hive/et/credentials.json"));
        let r = render(&a, &o).unwrap();
        assert!(!r.uses_credential);
        assert!(
            r.toml
                .contains("network_secret = \"${HIVE_ET_SECRET_MAIN}\"")
        );
        assert!(!r.toml.contains("AbC123xyz"));
        assert!(r.toml.contains("[secure_mode]\nenabled = true"));
        // Both keys: EasyTier v2.6.4 does not generate them from TOML. Private one by env.
        assert!(r.toml.contains(
            "local_private_key = \"${HIVE_ET_KEY_MAIN}\"\nlocal_public_key = \"UFVCS0VZ\""
        ));
        assert!(!r.toml.contains("UFJJVktFWQ"));
        assert!(
            r.env
                .iter()
                .any(|(k, v)| k == "HIVE_ET_KEY_MAIN" && v.as_str() == "UFJJVktFWQ==")
        );
        assert!(!format!("{o:?}").contains("UFJJVktFWQ"));
        // Without a key pair the secret holder would never connect: refuse.
        assert!(render(&a, &NodeOptions::new("s1-0001", true, 7443)).is_err());
        assert!(r.toml.contains("disable_relay_data = true"));
        assert!(
            r.toml
                .contains("relay_network_whitelist = \"hv-c1aaaa hv-c2bbbb\"")
        );
        assert!(r.toml.contains("relay_all_peer_rpc = true"));
        assert!(r.toml.contains("no_tun = true"));
        assert!(r.toml.contains("tcp_whitelist = [\"7443\"]"));
        assert!(r.toml.contains("socks5_proxy = \"socks5://127.0.0.1:"));
        assert!(r.toml.contains("credential_file = "));
        let parsed: toml::Table = r.toml.parse().expect("valid toml");
        assert_eq!(parsed["flags"]["disable_relay_data"].as_bool(), Some(true));
        // top-level keys come before the first table
        let first_table = r.toml.find("\n[").unwrap();
        assert!(r.toml.find("socks5_proxy").unwrap() < first_table);
    }

    #[test]
    fn rejects_unsafe_input() {
        let mut a = main_member();
        a.auth = RoadAuth::Secret {
            network_secret: "has$dollar".into(),
        };
        assert!(render(&a, &NodeOptions::new("x", false, 7443)).is_err());
        let mut a = main_member();
        a.network_name = "bad name\"".into();
        assert!(render(&a, &NodeOptions::new("x", false, 7443)).is_err());
        let mut a = main_member();
        a.ipv4 = "10.88.0.5".into();
        assert!(render(&a, &NodeOptions::new("x", false, 7443)).is_err());
        // two credential networks in one process
        let mut b = main_member();
        b.id = "cline:c1-0001".into();
        assert!(render_all(&[main_member(), b], &NodeOptions::new("x", false, 7443)).is_err());
    }

    #[test]
    fn b_with_lines_renders() {
        let mut line = main_member();
        line.id = "cline:c7-ab12".into();
        line.kind = NetKind::CLine {
            b: hive_proto::DeviceId::parse("b2-7f3a").unwrap(),
            c: hive_proto::DeviceId::parse("c7-ab12").unwrap(),
        };
        line.network_name = "hv-LiNe000001".into();
        line.auth = RoadAuth::Secret {
            network_secret: "LineSecret1".into(),
        };
        line.ipv4 = "10.89.3.1/29".into();
        line.listeners = vec![];
        let mut o = keyed(NodeOptions::new("b2-7f3a", false, 7443));
        o.credential_file = Some(PathBuf::from("/var/lib/hive/et/lines/credentials.json"));
        let all = render_all(&[main_member(), line], &o).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[1].instance_name, "cline-c7-ab12");
        assert!(all[1].toml.contains("listeners = []"));
        assert!(all[1].toml.contains("credentials-cline-c7-ab12.json"));
        assert!(
            all[1]
                .env
                .iter()
                .any(|(k, _)| k == "HIVE_ET_SECRET_CLINE_C7_AB12")
        );
    }

    #[test]
    fn standby_relay_renders_without_address() {
        let mut a = main_member();
        a.id = "relay".into();
        a.kind = NetKind::Relay;
        a.auth = RoadAuth::Secret {
            network_secret: "AbC123xyz".into(),
        };
        a.ipv4 = String::new();
        a.private_mode = false;
        a.listeners = vec!["tcp://0.0.0.0:11020".into()];
        a.peers = vec![BootstrapPeer {
            uri: "tcp://127.0.0.1:11010".into(),
            public_key: None,
        }];
        a.relay_network_whitelist = Some(vec!["hv-c1aaaa".into()]);
        let r = render(&a, &keyed(NodeOptions::relay())).unwrap();
        assert!(!r.toml.contains("ipv4 ="));
        assert!(r.toml.contains("hostname = \"hive-relay\""));
        assert!(r.toml.contains("no_tun = true"));
        assert!(r.toml.contains("bind_device = false"));
        assert!(!r.toml.contains("disable_relay_data"));
        assert!(!r.toml.contains("socks5_proxy"));
        assert!(r.toml.contains("relay_network_whitelist = \"hv-c1aaaa\""));
        assert!(!r.toml.contains("AbC123xyz"));
        let parsed: toml::Table = r.toml.parse().expect("valid toml");
        assert_eq!(parsed["flags"]["private_mode"].as_bool(), Some(false));
        // An address or a credential is a mistake for the relay.
        let mut bad = a.clone();
        bad.ipv4 = "10.88.0.9/24".into();
        assert!(render(&bad, &keyed(NodeOptions::relay())).is_err());
    }

    #[test]
    fn a_new_revision_alone_renders_the_same() {
        let o = NodeOptions::new("b2-7f3a", false, 7443);
        let mut a = main_member();
        let first = render(&a, &o).unwrap();
        a.revision += 5;
        assert_eq!(render(&a, &o).unwrap(), first);
        a.ipv4 = "10.88.0.6/24".into();
        assert_ne!(render(&a, &o).unwrap(), first);
    }

    #[test]
    fn each_network_gets_its_own_proxy_port() {
        assert_eq!(socks5_port(7443, "10.88.0.5/24"), 7446);
        assert_eq!(socks5_port(7443, "10.88.0.9"), 7446);
        assert_eq!(socks5_port(7443, "10.89.3.1/29"), 7546);
        assert_eq!(
            socks5_port(7443, "10.89.3.2"),
            7546,
            "B's side and C's address agree"
        );
        assert_ne!(socks5_port(7443, "10.89.4.1/29"), 7546);
        let mut line = main_member();
        line.id = "cline:c7-ab12".into();
        line.ipv4 = "10.89.3.1/29".into();
        line.auth = RoadAuth::Secret {
            network_secret: "LineSecret1".into(),
        };
        let all = render_all(
            &[main_member(), line],
            &keyed(NodeOptions::new("b2", true, 7443)),
        )
        .unwrap();
        assert!(all[0].toml.contains("socks5://127.0.0.1:7446"));
        assert!(all[1].toml.contains("socks5://127.0.0.1:7546"));
    }

    #[test]
    fn toml_escaping() {
        assert_eq!(q("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(q("line\nnext"), "\"line\\nnext\"");
    }

    #[test]
    fn owner_only_ports_render_acl_chain_only_on_secure_main_network() {
        let base_opts = NodeOptions::new("x1-0001", false, 7443);
        let base_rendered = render(&main_member(), &base_opts).unwrap();
        assert!(!base_rendered.toml.contains("acl"));

        // Main network + secure mode + both TCP and UDP own ports
        let mut both = base_opts.clone();
        both.open = OpenPorts {
            tcp: vec![3389],
            udp: vec![],
            own_tcp: vec!["7444".parse().unwrap()],
            own_udp: vec!["49152-65535".parse().unwrap()],
        };
        let r = render(&main_member(), &both).unwrap();
        // Own ports never enter the whitelists.
        assert!(r.toml.contains("tcp_whitelist = [\"3389\", \"7443\"]"));
        assert!(r.toml.contains("udp_whitelist = [\"9\"]"));
        assert!(
            !r.toml
                .contains("tcp_whitelist = [\"3389\", \"7443\", \"7444\"]")
        );

        let parsed: toml::Table = r.toml.parse().expect("valid toml");
        let chains = parsed["acl"]["acl_v1"]["chains"].as_array().unwrap();
        assert_eq!(chains.len(), 1);
        let chain = chains[0].as_table().unwrap();
        assert_eq!(chain["name"].as_str(), Some("hive_own"));
        assert_eq!(chain["chain_type"].as_integer(), Some(1));
        assert_eq!(chain["enabled"].as_bool(), Some(true));
        assert_eq!(chain["default_action"].as_integer(), Some(1));

        let rules = chain["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 2);

        let tcp_rule = rules[0].as_table().unwrap();
        assert_eq!(tcp_rule["name"].as_str(), Some("own_tcp"));
        assert_eq!(tcp_rule["priority"].as_integer(), Some(2000));
        assert_eq!(tcp_rule["enabled"].as_bool(), Some(true));
        assert_eq!(tcp_rule["protocol"].as_integer(), Some(1));
        assert_eq!(
            tcp_rule["ports"].as_array().unwrap(),
            &[toml::Value::String("7444".into())]
        );
        assert_eq!(
            tcp_rule["source_groups"].as_array().unwrap(),
            &[toml::Value::String(OWN_GROUP.into())]
        );
        assert_eq!(tcp_rule["action"].as_integer(), Some(1));
        assert_eq!(tcp_rule["stateful"].as_bool(), Some(true));

        let udp_rule = rules[1].as_table().unwrap();
        assert_eq!(udp_rule["name"].as_str(), Some("own_udp"));
        assert_eq!(udp_rule["priority"].as_integer(), Some(2000));
        assert_eq!(udp_rule["enabled"].as_bool(), Some(true));
        assert_eq!(udp_rule["protocol"].as_integer(), Some(2));
        assert_eq!(
            udp_rule["ports"].as_array().unwrap(),
            &[toml::Value::String("49152-65535".into())]
        );
        assert_eq!(
            udp_rule["source_groups"].as_array().unwrap(),
            &[toml::Value::String(OWN_GROUP.into())]
        );
        assert_eq!(udp_rule["action"].as_integer(), Some(1));
        assert!(udp_rule.get("stateful").is_none());

        // Only TCP: no UDP rule.
        let mut tcp_only = base_opts.clone();
        tcp_only.open.own_tcp = vec!["7444".parse().unwrap()];
        let r = render(&main_member(), &tcp_only).unwrap();
        let parsed: toml::Table = r.toml.parse().expect("valid toml");
        let rules = parsed["acl"]["acl_v1"]["chains"][0]["rules"]
            .as_array()
            .unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["name"].as_str(), Some("own_tcp"));

        // Only UDP: no TCP rule.
        let mut udp_only = base_opts.clone();
        udp_only.open.own_udp = vec!["49152-65535".parse().unwrap()];
        let r = render(&main_member(), &udp_only).unwrap();
        let parsed: toml::Table = r.toml.parse().expect("valid toml");
        let rules = parsed["acl"]["acl_v1"]["chains"][0]["rules"]
            .as_array()
            .unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["name"].as_str(), Some("own_udp"));

        // Empty own ports: identical to rendering without own ports.
        let mut empty_own = base_opts.clone();
        empty_own.open = OpenPorts::default();
        assert_eq!(render(&main_member(), &empty_own).unwrap(), base_rendered);

        // Shared-password mode (secure_mode = false): no ACL chain.
        let mut shared = main_member();
        shared.secure_mode = false;
        shared.auth = RoadAuth::Secret {
            network_secret: "AbC123xyz".into(),
        };
        let r = render(&shared, &both).unwrap();
        assert!(!r.toml.contains("acl"));

        // Private C-line: no ACL chain.
        let mut line = main_member();
        line.id = "cline:c7-ab12".into();
        line.kind = NetKind::CLine {
            b: hive_proto::DeviceId::parse("x1-0001").unwrap(),
            c: hive_proto::DeviceId::parse("c7-ab12").unwrap(),
        };
        line.ipv4 = "10.89.3.1/29".into();
        let r = render(&line, &both).unwrap();
        assert!(!r.toml.contains("acl"));

        // Standby relay: no ACL chain.
        let mut relay = main_member();
        relay.id = "relay".into();
        relay.kind = NetKind::Relay;
        relay.auth = RoadAuth::Secret {
            network_secret: "AbC123xyz".into(),
        };
        relay.ipv4 = String::new();
        let mut relay_opts = keyed(NodeOptions::relay());
        relay_opts.open = both.open.clone();
        let r = render(&relay, &relay_opts).unwrap();
        assert!(!r.toml.contains("acl"));
    }
}
