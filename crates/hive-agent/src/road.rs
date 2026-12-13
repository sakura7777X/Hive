//! The agent's view of the road: which networks it should run, whether it runs them in
//! TUN or no-TUN mode, and the status it reports in heartbeats. All EasyTier work is
//! delegated to `hive-et`.

use std::net::IpAddr;
use std::sync::RwLock;

use hive_et::config::NodeOptions;
use hive_et::status::{PathHints, net_status};
use hive_et::supervisor::{Supervisor, SupervisorConfig};
use hive_proto::heartbeat::{NetStatus, RoadMode, RoadStatus};
use hive_proto::net::{NetKind, NetworkAssignment};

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
        o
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
                        options: NodeOptions::relay(),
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
    pub async fn apply(
        &self,
        hostname: &str,
        list: Vec<NetworkAssignment>,
    ) -> anyhow::Result<bool> {
        let (relay, list): (Vec<_>, Vec<_>) =
            list.into_iter().partition(|a| a.kind == NetKind::Relay);
        let changed = self.apply_networks(hostname, list.clone()).await;
        let relay = relay.into_iter().next();
        if let Ok(mut a) = self.assignments.write() {
            a.extend(relay.clone());
        }
        self.save();
        self.apply_relay(relay).await?;
        changed
    }

    fn save(&self) {
        if let Ok(json) = serde_json::to_vec_pretty(&self.assignments()) {
            // assignments contain road secrets/credentials: private file
            let _ = write_private(&self.paths.assignments(), &json);
        }
    }

    async fn apply_networks(
        &self,
        hostname: &str,
        list: Vec<NetworkAssignment>,
    ) -> anyhow::Result<bool> {
        if let Ok(mut a) = self.assignments.write() {
            *a = list.clone();
        }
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
