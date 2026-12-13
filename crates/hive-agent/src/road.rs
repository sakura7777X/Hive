//! The agent's view of the road: which networks it should run, whether it runs them in
//! TUN or no-TUN mode, and the status it reports in heartbeats. All EasyTier work is
//! delegated to `hive-et`.

use std::net::IpAddr;
use std::sync::RwLock;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hive_et::config::{NodeOptions, SecureKey};
use hive_et::status::{PathHints, net_status};
use hive_et::supervisor::{Supervisor, SupervisorConfig};
use hive_proto::heartbeat::{NetStatus, RoadMode, RoadStatus};
use hive_proto::net::{NetKind, NetworkAssignment};
use zeroize::Zeroizing;

use crate::config::{AgentConfig, NoTun};
use crate::paths::{Paths, write_private};

pub struct Road {
    paths: Paths,
    cfg: AgentConfig,
    no_tun: bool,
    sup: RwLock<Option<Supervisor>>,
    /// The VPS's standby relay (only on the S device, only while the fallback is on). Its
    /// own process, so switching it never touches the main node (decision D-07, revised).
    relay_sup: RwLock<Option<Supervisor>>,
    assignments: RwLock<Vec<NetworkAssignment>>,
    hostname: RwLock<String>,
    /// One config change at a time (review F-29).
    apply_lock: tokio::sync::Mutex<()>,
    /// Secure-mode key pairs for the networks we join with the secret (A, S, a B's private
    /// lines) and for the standby relay. Fresh per process start, like EasyTier's own
    /// `--secure-mode`; nobody pins them yet.
    key: SecureKey,
    relay_key: SecureKey,
}

/// A random X25519 key pair in EasyTier's format (standard base64).
fn secure_key() -> SecureKey {
    let secret =
        x25519_dalek::StaticSecret::from(*Zeroizing::new(hive_crypto::random_bytes::<32>()));
    SecureKey {
        private_b64: Zeroizing::new(STANDARD.encode(Zeroizing::new(secret.to_bytes()).as_slice())),
        public_b64: STANDARD.encode(x25519_dalek::PublicKey::from(&secret).as_bytes()),
    }
}

/// Can this machine create a virtual adapter?
fn detect_no_tun(cfg: &AgentConfig, paths: &Paths) -> bool {
    match cfg.no_tun {
        NoTun::Always => true,
        NoTun::Never => false,
        NoTun::Auto => {
            if cfg!(target_os = "linux") {
                !(std::path::Path::new("/dev/net/tun").exists() && crate::paths::is_privileged())
            } else if cfg!(windows) {
                // TUN needs wintun.dll next to easytier-core and administrator rights.
                !paths.easytier_dir.join("wintun.dll").exists()
            } else {
                !crate::paths::is_privileged()
            }
        }
    }
}

impl Road {
    pub fn new(paths: Paths, cfg: AgentConfig) -> Self {
        let no_tun = detect_no_tun(&cfg, &paths);
        let assignments = std::fs::read_to_string(paths.assignments())
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        Self {
            paths,
            cfg,
            no_tun,
            sup: RwLock::new(None),
            relay_sup: RwLock::new(None),
            assignments: RwLock::new(assignments),
            hostname: RwLock::new(String::new()),
            apply_lock: tokio::sync::Mutex::new(()),
            key: secure_key(),
            relay_key: secure_key(),
        }
    }

    pub fn no_tun(&self) -> bool {
        self.no_tun
    }

    pub fn assignments(&self) -> Vec<NetworkAssignment> {
        self.assignments
            .read()
            .map(|a| a.clone())
            .unwrap_or_default()
    }

    /// Virtual addresses of this device (without prefix).
    pub fn my_ips(&self) -> Vec<IpAddr> {
        self.assignments()
            .iter()
            .filter_map(|a| a.ipv4.split('/').next()?.parse().ok())
            .collect()
    }

    fn options(&self, hostname: &str) -> NodeOptions {
        let mut o = NodeOptions::new(hostname, self.no_tun, self.cfg.peer_port);
        o.credential_file = Some(self.paths.et_work().join("credentials.json"));
        o.secure_key = Some(self.key.clone());
        o
    }

    fn relay_options(&self) -> NodeOptions {
        NodeOptions {
            secure_key: Some(self.relay_key.clone()),
            ..NodeOptions::relay()
        }
    }

    fn supervisor(&self) -> Option<Supervisor> {
        self.sup.read().ok().and_then(|s| s.clone())
    }

    fn relay_supervisor(&self) -> Option<Supervisor> {
        self.relay_sup.read().ok().and_then(|s| s.clone())
    }

    /// Start, update or stop the standby relay process.
    async fn apply_relay(&self, relay: Option<NetworkAssignment>) -> anyhow::Result<()> {
        match (relay, self.relay_supervisor()) {
            (Some(a), Some(sup)) => {
                sup.apply(vec![a]).await?;
            }
            (Some(a), None) => {
                let sup = Supervisor::spawn(
                    SupervisorConfig {
                        core_bin: self.paths.easytier_core(),
                        cli_bin: self.paths.easytier_cli(),
                        work_dir: self.paths.et_work().join("relay"),
                        rpc_port: self.cfg.rpc_port.wrapping_add(1),
                        options: self.relay_options(),
                    },
                    vec![a],
                );
                if let Ok(mut s) = self.relay_sup.write() {
                    *s = Some(sup);
                }
            }
            (None, Some(sup)) => {
                if let Ok(mut s) = self.relay_sup.write() {
                    *s = None;
                }
                sup.stop().await;
            }
            (None, None) => {}
        }
        Ok(())
    }

    /// Start (or update) the road with these networks. `hostname` = our device id.
    ///
    /// Everything is checked before anything is touched, and the new set is saved (for a
    /// road-first restart) before it is handed to EasyTier. EasyTier itself keeps retrying
    /// in the background; [`Road::wait_ready`] says when it actually runs.
    pub async fn apply(
        &self,
        hostname: &str,
        list: Vec<NetworkAssignment>,
    ) -> anyhow::Result<bool> {
        let _one_at_a_time = self.apply_lock.lock().await;
        let (relay, list): (Vec<_>, Vec<_>) =
            list.into_iter().partition(|a| a.kind == NetKind::Relay);
        let relay = relay.into_iter().next();
        hive_et::config::render_all(&list, &self.options(hostname))?;
        if let Some(r) = &relay {
            hive_et::config::render(r, &self.relay_options())?;
        }
        let mut all = list.clone();
        all.extend(relay.clone());
        self.save(&all)?;
        if let Ok(mut a) = self.assignments.write() {
            *a = all;
        }
        let changed = self.apply_networks(hostname, list).await?;
        self.apply_relay(relay).await?;
        Ok(changed)
    }

    fn save(&self, list: &[NetworkAssignment]) -> anyhow::Result<()> {
        // assignments contain road secrets/credentials: private file
        write_private(&self.paths.assignments(), &serde_json::to_vec_pretty(list)?)?;
        Ok(())
    }

    /// Wait until EasyTier answers for every network we were told to run.
    pub async fn wait_ready(&self, timeout: std::time::Duration) -> anyhow::Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        for a in self.assignments() {
            let sup = if a.kind == NetKind::Relay {
                self.relay_supervisor()
            } else {
                self.supervisor()
            };
            let sup = sup.ok_or_else(|| anyhow::anyhow!("road not started"))?;
            anyhow::ensure!(!sup.state().stopped_on_purpose, "road stopped on purpose");
            let cli = sup.cli(&hive_et::config::instance_name_for(&a.id));
            loop {
                if sup.state().running && cli.node_info().await.is_ok() {
                    break;
                }
                anyhow::ensure!(
                    tokio::time::Instant::now() < deadline,
                    "EasyTier did not come up for {}",
                    a.id
                );
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
        }
        Ok(())
    }

    async fn apply_networks(
        &self,
        hostname: &str,
        list: Vec<NetworkAssignment>,
    ) -> anyhow::Result<bool> {
        let existing = self.supervisor();
        let same_host = self
            .hostname
            .read()
            .map(|h| *h == hostname)
            .unwrap_or(false);
        match existing {
            Some(sup) if same_host => Ok(sup.apply(list).await?),
            _ => {
                if let Some(old) = existing {
                    old.stop().await;
                }
                if let Ok(mut h) = self.hostname.write() {
                    *h = hostname.to_string();
                }
                let sup = Supervisor::spawn(
                    SupervisorConfig {
                        core_bin: self.paths.easytier_core(),
                        cli_bin: self.paths.easytier_cli(),
                        work_dir: self.paths.et_work(),
                        rpc_port: self.cfg.rpc_port,
                        options: self.options(hostname),
                    },
                    list,
                );
                if let Ok(mut s) = self.sup.write() {
                    *s = Some(sup);
                }
                Ok(true)
            }
        }
    }

    /// Start from the last saved assignments (boot, before the desk answers — plan §8.2).
    pub async fn resume(&self, hostname: &str) {
        let saved = self.assignments();
        if !saved.is_empty()
            && let Err(e) = self.apply(hostname, saved).await
        {
            tracing::warn!("road resume failed: {e}");
        }
    }

    /// 一键断开: stop the road but keep everything else running.
    pub async fn stop(&self) {
        for s in [self.supervisor(), self.relay_supervisor()]
            .into_iter()
            .flatten()
        {
            s.stop().await;
        }
    }

    pub async fn start(&self) {
        for s in [self.supervisor(), self.relay_supervisor()]
            .into_iter()
            .flatten()
        {
            s.start().await;
        }
    }

    pub fn is_stopped(&self) -> bool {
        self.supervisor()
            .is_some_and(|s| s.state().stopped_on_purpose)
    }

    /// CLI handle for one network (`main`, `cline:<c>`, `relay`).
    pub fn cli(&self, assignment_id: &str) -> Option<hive_et::cli::EtCli> {
        let relay = self
            .assignments()
            .iter()
            .any(|a| a.id == assignment_id && a.kind == NetKind::Relay);
        if relay {
            self.relay_supervisor()
        } else {
            self.supervisor()
        }
        .map(|s| s.cli(&hive_et::config::instance_name_for(assignment_id)))
    }

    /// Road status for heartbeats. `vps_hostname` = the S device id (see
    /// [`crate::agent::Agent::vps_hostname`]).
    pub async fn status(&self, vps_hostname: Option<String>) -> RoadStatus {
        let sup = self.supervisor();
        let mode = if self.is_stopped() {
            RoadMode::Stopped
        } else if self.no_tun {
            RoadMode::NoTun
        } else {
            RoadMode::Tun
        };
        let Some(sup) = sup else {
            return RoadStatus {
                mode,
                et_version: None,
                networks: vec![],
            };
        };
        let hints = PathHints { vps_hostname };
        let mut nets = Vec::new();
        let mut version = None;
        for a in self.assignments() {
            let relay = a.kind == NetKind::Relay;
            let Some(sup) = (if relay {
                self.relay_supervisor()
            } else {
                Some(sup.clone())
            }) else {
                continue;
            };
            let cli = sup.cli(&hive_et::config::instance_name_for(&a.id));
            let my_ip = a
                .ipv4
                .split('/')
                .next()
                .filter(|ip| !ip.is_empty())
                .map(String::from);
            if !sup.state().running {
                nets.push(NetStatus {
                    id: a.id.clone(),
                    running: false,
                    ipv4: my_ip,
                    peers: vec![],
                    nodes: vec![],
                    relays: vec![],
                });
                continue;
            }
            let (peers, routes, connectors) =
                tokio::join!(cli.peers(), cli.routes(), cli.connectors());
            if version.is_none() && !relay {
                version = cli.node_info().await.ok().map(|n| n.version);
            }
            let running = peers.is_ok();
            nets.push(net_status(
                &a.id,
                running,
                my_ip,
                &peers.unwrap_or_default(),
                &routes.unwrap_or_default(),
                &connectors.unwrap_or_default(),
                &hints,
            ));
        }
        RoadStatus {
            mode,
            et_version: version,
            networks: nets,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hive_proto::net::{AssignmentPhase, RelayData, RoadAuth};

    fn road(dir: &std::path::Path) -> Road {
        let empty = dir.join("no-easytier");
        std::fs::create_dir_all(&empty).unwrap();
        let cfg = AgentConfig {
            state_dir: Some(dir.join("state")),
            easytier_dir: Some(empty),
            no_tun: NoTun::Always,
            ..Default::default()
        };
        std::fs::create_dir_all(dir.join("state")).unwrap();
        Road::new(Paths::resolve(&cfg), cfg)
    }

    fn main(revision: u64, name: &str) -> NetworkAssignment {
        NetworkAssignment {
            id: "main".into(),
            kind: NetKind::Main,
            network_name: name.into(),
            auth: RoadAuth::Credential {
                credential: "Q1JFRA==".into(),
            },
            ipv4: "10.88.0.5/24".into(),
            peers: vec![],
            listeners: vec![],
            relay_data: RelayData::Normal,
            private_mode: true,
            secure_mode: true,
            relay_network_whitelist: None,
            revision,
            phase: AssignmentPhase::Active,
        }
    }

    #[tokio::test]
    async fn a_rejected_config_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let r = road(dir.path());
        r.apply("b2-7f3a", vec![main(1, "hv-good")]).await.unwrap();
        let saved = std::fs::read(r.paths.assignments()).unwrap();
        // EasyTier would refuse this network name: nothing is saved or replaced.
        assert!(r.apply("b2-7f3a", vec![main(2, "bad name")]).await.is_err());
        assert_eq!(std::fs::read(r.paths.assignments()).unwrap(), saved);
        assert_eq!(r.assignments()[0].network_name, "hv-good");
        // Without a running EasyTier there is nothing to confirm to the desk.
        assert!(
            r.wait_ready(std::time::Duration::from_millis(600))
                .await
                .is_err()
        );
        r.stop().await;
    }
}
