//! The agent's view of the road: which networks it should run, whether it runs them in
//! TUN or no-TUN mode, and the status it reports in heartbeats. All EasyTier work is
//! delegated to `hive-et`.

use std::net::IpAddr;
use std::sync::RwLock;

use hive_et::config::NodeOptions;
use hive_et::status::{PathHints, net_status};
use hive_et::supervisor::{Supervisor, SupervisorConfig};
use hive_proto::heartbeat::{NetStatus, RoadMode, RoadStatus};
use hive_proto::net::NetworkAssignment;

use crate::config::{AgentConfig, NoTun};
use crate::paths::{Paths, write_private};

pub struct Road {
    paths: Paths,
    cfg: AgentConfig,
    no_tun: bool,
    sup: RwLock<Option<Supervisor>>,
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

    /// Start (or update) the road with these networks. `hostname` = our device id.
    pub async fn apply(
        &self,
        hostname: &str,
        list: Vec<NetworkAssignment>,
    ) -> anyhow::Result<bool> {
        if let Ok(json) = serde_json::to_vec_pretty(&list) {
            // assignments contain road secrets/credentials: private file
            let _ = write_private(&self.paths.assignments(), &json);
        }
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
        if let Some(s) = self.supervisor() {
            s.stop().await;
        }
    }

    pub async fn start(&self) {
        if let Some(s) = self.supervisor() {
            s.start().await;
        }
    }

    pub fn is_stopped(&self) -> bool {
        self.supervisor()
            .is_some_and(|s| s.state().stopped_on_purpose)
    }

    /// CLI handle for one network (`main`, `cline:<c>`).
    pub fn cli(&self, assignment_id: &str) -> Option<hive_et::cli::EtCli> {
        self.supervisor()
            .map(|s| s.cli(&hive_et::config::instance_name_for(assignment_id)))
    }

    /// Road status for heartbeats.
    pub async fn status(&self) -> RoadStatus {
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
        let state = sup.state();
        let hints = PathHints {
            vps_hostname: self.cfg.vps_hostname.clone(),
        };
        let mut nets = Vec::new();
        let mut version = None;
        for a in self.assignments() {
            let cli = sup.cli(&hive_et::config::instance_name_for(&a.id));
            let my_ip = a.ipv4.split('/').next().map(String::from);
            if !state.running {
                nets.push(NetStatus {
                    id: a.id.clone(),
                    running: false,
                    ipv4: my_ip,
                    peers: vec![],
                    nodes: vec![],
                });
                continue;
            }
            let (peers, routes) = tokio::join!(cli.peers(), cli.routes());
            if version.is_none() {
                version = cli.node_info().await.ok().map(|n| n.version);
            }
            let running = peers.is_ok();
            nets.push(net_status(
                &a.id,
                running,
                my_ip,
                &peers.unwrap_or_default(),
                &routes.unwrap_or_default(),
                vec![],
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
