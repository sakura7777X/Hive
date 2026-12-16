//! The agent's view of the road: which networks it should run, whether it runs them in
//! TUN or no-TUN mode, and the status it reports in heartbeats. All EasyTier work is
//! delegated to `hive-et`.
//!
//! Networks run in up to three `easytier-core` processes ([`Process`]): the device's own
//! network, a B's private lines, and the VPS's standby relay. Each has its own work
//! directory and RPC port. Only the main network can expose extra local ports, and
//! never the agent's local API or any supervisor's RPC portal (D-19, D-24).

use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hive_et::cli::ConnectorRow;
use hive_et::config::{NodeOptions, SecureKey, credential_file_name, instance_name_for};
use hive_et::status::{PathHints, has_public_relay_hop, net_status};
use hive_et::supervisor::{Supervisor, SupervisorConfig};
use hive_proto::heartbeat::{NetStatus, RoadMode, RoadStatus};
use hive_proto::net::{NetKind, NetworkAssignment, OpenPorts};
use hive_proto::ui::LocalSettings;
use zeroize::Zeroizing;

use crate::config::{AgentConfig, NoTun};
use crate::paths::{Paths, write_private};

/// Which EasyTier process a network runs in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Process {
    /// The device's own network: the main network, or a C's private line.
    Own,
    /// A B's private lines (it holds their secrets). Not in the main network's process:
    /// with v2.6.4, a credential member inside a multi-network process breaks a shared
    /// node's trust list for its network, and the B cannot rejoin public nodes after a
    /// drop (lab test 7b, bug 5).
    Lines,
    /// The VPS's standby relay (D-07, revised): switching it never touches the main node.
    Relay,
}

impl Process {
    const ALL: [Process; 3] = [Process::Own, Process::Lines, Process::Relay];

    fn of(a: &NetworkAssignment, own: &str) -> Self {
        match &a.kind {
            NetKind::Relay => Process::Relay,
            NetKind::CLine { b, .. } if b.as_str() == own => Process::Lines,
            _ => Process::Own,
        }
    }

    fn work_dir(self, paths: &Paths) -> PathBuf {
        let work = paths.et_work();
        match self {
            Self::Own => work,
            Self::Relay => work.join("relay"),
            Self::Lines => work.join("lines"),
        }
    }

    fn rpc_port(self, base: u16) -> u16 {
        match self {
            Self::Own => base,
            Self::Relay => base.wrapping_add(1),
            Self::Lines => base.wrapping_add(2),
        }
    }
}

pub(crate) fn normalize_ports(cfg: &AgentConfig, ports: &OpenPorts) -> Result<OpenPorts, String> {
    let mut reserved = vec![cfg.local_port];
    reserved.extend(Process::ALL.map(|p| p.rpc_port(cfg.rpc_port)));
    ports.normalized(&reserved)
}

/// Never descend into another supervisor's directory or follow a directory link.
fn clean_credentials(dir: &Path, keep: &[String]) -> std::io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if !meta.is_dir() => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
        _ => {}
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if (name == "credentials.json"
            || name.starts_with("credentials-") && name.ends_with(".json"))
            && !keep.iter().any(|file| file == name)
            && entry.file_type()?.is_file()
            && let Err(e) = fs::remove_file(entry.path())
        {
            tracing::warn!("could not remove stale road credentials: {e}");
        }
    }
    Ok(())
}

pub struct Road {
    paths: Paths,
    cfg: AgentConfig,
    no_tun: bool,
    sups: RwLock<HashMap<Process, Supervisor>>,
    assignments: RwLock<Vec<NetworkAssignment>>,
    hostname: RwLock<String>,
    open: RwLock<OpenPorts>,
    /// 一键断开 was asked for and not undone. Kept apart from the supervisors: it must
    /// also hold before any process exists (the boot window, review G-07).
    user_stop: std::sync::atomic::AtomicBool,
    /// One config change at a time (review F-29).
    apply_lock: tokio::sync::Mutex<()>,
    #[cfg(test)]
    pub(crate) applies: std::sync::atomic::AtomicUsize,
    /// Secure-mode key pairs for management nodes (A, S)
    /// and for the standby relay. Fresh per process start, like EasyTier's own
    /// `--secure-mode`; nobody pins them yet.
    key: SecureKey,
    relay_key: SecureKey,
    /// Cached TCP probe outcomes for non-direct main-net peers (D-26).
    pub(crate) probe: crate::probe::ProbeStore,
    slow_facts: std::sync::Mutex<SlowFacts>,
}

/// What EasyTier said that hardly ever changes. Every question starts a process, and on a
/// small server that is throttled by its provider those alone used up its share of the CPU.
#[derive(Default)]
struct SlowFacts {
    version: Option<String>,
    /// Network instance → its relay connections and when they were read.
    connectors: HashMap<String, (std::time::Instant, Vec<ConnectorRow>)>,
}

/// How old the list of relay connections may be: about one heartbeat. Whom we reach is asked
/// every time; that is what the standby relay is switched by.
const CONNECTORS_FOR: std::time::Duration = std::time::Duration::from_secs(25);

impl crate::agent::Agent {
    pub(crate) async fn set_settings(
        &self,
        mut settings: LocalSettings,
    ) -> anyhow::Result<LocalSettings> {
        settings.road_open = normalize_ports(&self.cfg, &settings.road_open)
            .map_err(|msg| crate::dispatch::err(hive_proto::envelope::ErrorCode::Invalid, msg))?;
        let _guard = self.road.apply_lock.lock().await;
        let ports = &settings.road_open;
        self.save_settings(&settings)?;
        if self.road.open_ports() != *ports {
            *self.road.open.write().unwrap() = ports.clone();
            self.audit_road_ports(ports);
            // A stopped road picks up the new options on explicit start, not on PUT.
            if !self.road.is_stopped() {
                self.road.restart_main().await?;
            }
        }
        Ok(settings)
    }

    /// Read and merge under the same lock as apply: adding/removing a line must not
    /// restore a main assignment that was superseded by a concurrent desk push.
    pub(crate) async fn apply_networks(
        &self,
        hostname: &str,
        desk: Option<Vec<NetworkAssignment>>,
    ) -> anyhow::Result<()> {
        let _guard = self.road.apply_lock.lock().await;
        let all = desk.unwrap_or_else(|| self.road.assignments());
        #[cfg(feature = "manage")]
        if self.identity().and_then(|id| id.role()) == Some(hive_proto::Role::B) {
            let mut all = all;
            let updates = crate::lines::merge(self, &mut all)?;
            self.road.apply_locked(hostname, all).await?;
            return crate::lines::save_updates(self, updates);
        }
        self.road.apply_locked(hostname, all).await?;
        Ok(())
    }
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
    pub(crate) fn new(paths: Paths, cfg: AgentConfig, open: OpenPorts) -> Self {
        let no_tun = detect_no_tun(&cfg, &paths);
        let assignments = std::fs::read_to_string(paths.assignments())
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        Self {
            paths,
            cfg,
            no_tun,
            sups: RwLock::new(HashMap::new()),
            assignments: RwLock::new(assignments),
            hostname: RwLock::new(String::new()),
            open: RwLock::new(open),
            user_stop: Default::default(),
            apply_lock: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            applies: Default::default(),
            key: secure_key(),
            relay_key: secure_key(),
            probe: crate::probe::ProbeStore::new(),
            slow_facts: Default::default(),
        }
    }

    pub fn no_tun(&self) -> bool {
        self.no_tun
    }

    pub(crate) fn dial_mode(&self) -> crate::probe::DialMode {
        if self.no_tun {
            crate::probe::DialMode::Socks5 {
                base_port: self.cfg.peer_port,
            }
        } else {
            crate::probe::DialMode::Direct
        }
    }

    pub(crate) fn probe_raw_main(&self) -> Option<NetStatus> {
        self.probe.raw_main()
    }

    pub(crate) async fn probe_changed(&self) {
        self.probe.notified().await;
    }

    fn open_ports(&self) -> OpenPorts {
        self.open
            .read()
            .map(|ports| ports.clone())
            .unwrap_or_default()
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

    /// How one process is run: its directory, RPC port and node options.
    fn config_for(&self, p: Process, hostname: &str) -> SupervisorConfig {
        let work_dir = p.work_dir(&self.paths);
        let options = match p {
            Process::Relay => NodeOptions {
                secure_key: Some(self.relay_key.clone()),
                ..NodeOptions::relay()
            },
            Process::Own | Process::Lines => {
                let mut o = NodeOptions::new(hostname, self.no_tun, self.cfg.peer_port);
                if p == Process::Own {
                    o.open = self.open_ports();
                }
                o.credential_file = Some(work_dir.join("credentials.json"));
                o.secure_key = Some(self.key.clone());
                o
            }
        };
        SupervisorConfig {
            core_bin: self.paths.easytier_core(),
            cli_bin: self.paths.easytier_cli(),
            work_dir,
            rpc_port: p.rpc_port(self.cfg.rpc_port),
            options,
        }
    }

    fn sup(&self, p: Process) -> Option<Supervisor> {
        self.sups.read().ok()?.get(&p).cloned()
    }

    fn process_for(&self, a: &NetworkAssignment) -> Process {
        Process::of(a, &self.hostname.read().unwrap())
    }

    fn all_sups(&self) -> Vec<Supervisor> {
        self.sups
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Start (or update) the road with these networks. `hostname` = our device id.
    ///
    /// Everything is checked before anything is touched, and the new set is saved (for an
    /// offline restart) before it is handed to EasyTier. EasyTier itself keeps retrying
    /// in the background; [`Road::wait_ready`] says when it actually runs.
    pub async fn apply(
        &self,
        hostname: &str,
        list: Vec<NetworkAssignment>,
    ) -> anyhow::Result<bool> {
        let _one_at_a_time = self.apply_lock.lock().await;
        self.apply_locked(hostname, list).await
    }

    async fn apply_locked(
        &self,
        hostname: &str,
        list: Vec<NetworkAssignment>,
    ) -> anyhow::Result<bool> {
        let mut groups: HashMap<Process, Vec<NetworkAssignment>> = HashMap::new();
        for a in &list {
            groups
                .entry(Process::of(a, hostname))
                .or_default()
                .push(a.clone());
        }
        for (p, nets) in &groups {
            hive_et::config::render_all(nets, &self.config_for(*p, hostname).options)?;
        }
        self.save(&list)?;
        if self.kept_off() {
            // Stopped on purpose: keep the newest config for the explicit start, run nothing.
            if let Ok(mut h) = self.hostname.write() {
                *h = hostname.to_string();
            }
            if let Ok(mut a) = self.assignments.write() {
                *a = list;
            }
            self.probe.clear();
            return Ok(false);
        }
        #[cfg(test)]
        self.applies
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // The hostname is part of every process's options: a new one restarts them all.
        let new_host = self
            .hostname
            .write()
            .map(|mut h| {
                let changed = *h != hostname;
                *h = hostname.to_string();
                changed
            })
            .unwrap_or(true);
        let mut changed = false;
        let mut cleanup = Vec::new();
        for p in Process::ALL {
            let nets = groups.remove(&p).unwrap_or_default();
            if !nets.is_empty() || self.sup(p).is_some() {
                let keep: Vec<_> = nets
                    .iter()
                    .filter(|a| a.issues_credentials())
                    .map(|a| credential_file_name(&instance_name_for(&a.id), a.generation))
                    .collect();
                cleanup.push((p, keep));
            }
            changed |= self.apply_process(p, hostname, nets, new_host).await?;
        }
        for (p, keep) in cleanup {
            if let Err(e) = clean_credentials(&p.work_dir(&self.paths), &keep) {
                tracing::warn!("could not check stale road credentials: {e}");
            }
        }
        // Do not report the new generation while the old EasyTier can still answer RPC.
        if let Ok(mut a) = self.assignments.write() {
            *a = list;
        }
        if changed {
            self.probe.clear();
            *self.slow_facts.lock().unwrap() = SlowFacts::default();
        }
        Ok(changed)
    }

    async fn apply_process(
        &self,
        p: Process,
        hostname: &str,
        nets: Vec<NetworkAssignment>,
        restart: bool,
    ) -> anyhow::Result<bool> {
        match (self.sup(p), nets.is_empty()) {
            (None, true) => Ok(false),
            (Some(sup), true) => {
                if let Ok(mut m) = self.sups.write() {
                    m.remove(&p);
                }
                sup.stop().await;
                Ok(true)
            }
            (Some(sup), false) if !restart => Ok(sup.apply(nets).await?),
            (old, false) => {
                if let Some(old) = old {
                    old.stop().await;
                }
                let sup = Supervisor::spawn(self.config_for(p, hostname), nets);
                if let Ok(mut m) = self.sups.write() {
                    m.insert(p, sup);
                }
                Ok(true)
            }
        }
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
            let sup = self
                .sup(self.process_for(&a))
                .ok_or_else(|| anyhow::anyhow!("road not started"))?;
            anyhow::ensure!(!sup.state().stopped_on_purpose, "road stopped on purpose");
            let cli = sup.cli(&instance_name_for(&a.id));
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

    /// Boot fallback (D-24). Check under the apply lock so a simultaneous Welcome wins
    /// even if it arrived just as the timeout expired.
    pub async fn resume(&self, hostname: &str) {
        let _guard = self.apply_lock.lock().await;
        if !self.hostname.read().unwrap().is_empty() || self.kept_off() {
            return;
        }
        let saved = self.assignments();
        if !saved.is_empty()
            && let Err(e) = self.apply_locked(hostname, saved).await
        {
            tracing::warn!("road resume failed: {e}");
        }
    }

    /// Options belong to the supervisor, not the assignment. Recreate just the main
    /// supervisor; don't start a saved road while boot is still waiting for Welcome.
    async fn restart_main(&self) -> anyhow::Result<()> {
        let hostname = self.hostname.read().unwrap().clone();
        if hostname.is_empty() {
            return Ok(());
        }
        let own: Vec<_> = self
            .assignments()
            .into_iter()
            .filter(|a| Process::of(a, &hostname) == Process::Own)
            .collect();
        if own.iter().any(|a| a.kind == NetKind::Main) {
            self.apply_process(Process::Own, &hostname, own, true)
                .await?;
            self.probe.clear();
        }
        Ok(())
    }

    /// 一键断开: stop the road but keep everything else running. It stays stopped (also
    /// across configs pushed meanwhile and the boot fallback) until [`Road::start`].
    pub async fn stop(&self) {
        let _guard = self.apply_lock.lock().await;
        self.user_stop
            .store(true, std::sync::atomic::Ordering::SeqCst);
        for s in self.all_sups() {
            s.stop().await;
        }
        self.probe.clear();
    }

    /// Undo 一键断开 with the newest config (saved while stopped, or the saved one when the
    /// stop came before anything ran). `hostname` = our device id.
    pub async fn start(&self, hostname: &str) {
        if self.cfg.desk_only {
            return; // also for 全部恢复: this device has no road to bring back
        }
        let _guard = self.apply_lock.lock().await;
        if self
            .user_stop
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            let list = self.assignments();
            if !list.is_empty()
                && let Err(e) = self.apply_locked(hostname, list).await
            {
                tracing::warn!("road restart failed: {e}");
                return;
            }
        }
        if self.is_stopped()
            && let Err(e) = self.restart_main().await
        {
            tracing::warn!("road restart failed: {e}");
            return;
        }
        for s in self.all_sups() {
            s.start().await;
        }
    }

    /// Must not run whatever config arrives: stopped by the user, or never used at all.
    fn kept_off(&self) -> bool {
        self.cfg.desk_only || self.user_stop.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn is_stopped(&self) -> bool {
        self.kept_off()
            || self
                .sup(Process::Own)
                .is_some_and(|s| s.state().stopped_on_purpose)
    }

    /// Road status for heartbeats. `vps_hostname` = the S device id (see
    /// [`crate::agent::Agent::vps_hostname`]).
    pub async fn status(&self, vps_hostname: Option<String>) -> RoadStatus {
        let mode = if self.is_stopped() {
            RoadMode::Stopped
        } else if self.no_tun {
            RoadMode::NoTun
        } else {
            RoadMode::Tun
        };
        let mut nets = Vec::new();
        let mut version = None;
        for a in self.assignments() {
            let process = self.process_for(&a);
            let Some(sup) = self.sup(process) else {
                continue;
            };
            let cli = sup.cli(&instance_name_for(&a.id));
            let my_ip = a
                .ipv4
                .split('/')
                .next()
                .filter(|ip| !ip.is_empty())
                .map(String::from);
            if !sup.state().running {
                if a.kind == NetKind::Main {
                    self.probe.clear();
                }
                nets.push(NetStatus {
                    id: a.id.clone(),
                    running: false,
                    ipv4: my_ip,
                    peers: vec![],
                    nodes: vec![],
                    relays: vec![],
                    generation: Some(a.generation),
                });
                continue;
            }
            let (peers, routes) = tokio::join!(cli.peers(), cli.routes());
            let running = peers.is_ok();
            if !running {
                // It is starting or gone: read everything anew once it answers.
                *self.slow_facts.lock().unwrap() = SlowFacts::default();
            }
            if version.is_none() && process == Process::Own {
                version = self.slow_facts.lock().unwrap().version.clone();
                if version.is_none() && running {
                    version = cli.node_info().await.ok().map(|n| n.version);
                    self.slow_facts.lock().unwrap().version = version.clone();
                }
            }
            let known = self
                .slow_facts
                .lock()
                .unwrap()
                .connectors
                .get(&a.id)
                .cloned();
            let connectors = match known {
                Some((at, rows)) if at.elapsed() < CONNECTORS_FOR => rows,
                _ if running => {
                    let rows = cli.connectors().await.unwrap_or_default();
                    self.slow_facts
                        .lock()
                        .unwrap()
                        .connectors
                        .insert(a.id.clone(), (std::time::Instant::now(), rows.clone()));
                    rows
                }
                _ => vec![],
            };
            let peers = peers.unwrap_or_default();
            let routes = routes.unwrap_or_default();
            let peer_remotes = if has_public_relay_hop(&routes, vps_hostname.as_deref()) {
                cli.peer_remotes().await.unwrap_or_default()
            } else {
                HashMap::new()
            };
            let hints = PathHints {
                vps_hostname: vps_hostname.clone(),
                peer_remotes,
            };
            let mut st = net_status(&a.id, running, my_ip, &peers, &routes, &connectors, &hints);
            st.generation = Some(a.generation);
            if a.kind == NetKind::Main {
                self.probe.update_and_apply(&mut st);
            }
            nets.push(st);
        }
        RoadStatus {
            mode,
            et_version: version,
            networks: nets,
            open_ports: self.open_ports(),
            desk_only: self.cfg.desk_only,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hive_proto::audit::AuditKind;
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
        Road::new(Paths::resolve(&cfg), cfg, OpenPorts::default())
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
            generation: 0,
        }
    }

    #[test]
    fn a_bs_private_lines_run_apart_from_its_main_network() {
        let mut line = main(1, "hv-line");
        line.id = "cline:c7-ab12".into();
        line.kind = NetKind::CLine {
            b: hive_proto::DeviceId::parse("b2-7f3a").unwrap(),
            c: hive_proto::DeviceId::parse("c7-ab12").unwrap(),
        };
        line.secure_mode = false;
        line.auth = RoadAuth::Secret {
            network_secret: "LineSecret1".into(),
        };
        let mut relay = main(1, "hv-main");
        relay.kind = NetKind::Relay;
        assert_eq!(Process::of(&main(1, "hv-main"), "b2-7f3a"), Process::Own);
        assert_eq!(Process::of(&line, "b2-7f3a"), Process::Lines);
        assert_eq!(Process::of(&line, "c7-ab12"), Process::Own);
        assert_eq!(Process::of(&relay, "s1-0001"), Process::Relay);
    }

    #[tokio::test]
    async fn port_changes_replace_only_main_and_reach_options_audit_and_heartbeats() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let [agent, _] = crate::agent::test_pair(dir.path());
        let id = agent.identity().unwrap().device_id;
        let host = id.as_str();
        let road = &agent.road;
        let mut main = crate::lifecycle_tests::main_road(1);
        main.secure_mode = true;
        let mut line = crate::lifecycle_tests::main_road(1);
        line.id = "cline:child".into();
        line.kind = NetKind::CLine {
            b: id.clone(),
            c: "child".parse().unwrap(),
        };
        line.ipv4 = "10.89.1.1/29".into();
        road.apply(host, vec![main.clone(), line]).await.unwrap();
        let watch = |p| road.sup(p).unwrap().watch();
        let own = watch(Process::Own);
        let lines = watch(Process::Lines);
        let mut settings = agent.settings();
        settings.road_open = OpenPorts {
            tcp: vec![8080, 3389, 3389],
            udp: vec![3389],
            own_tcp: vec!["7444".parse().unwrap()],
            own_udp: vec![
                "60000-65535".parse().unwrap(),
                "49152-60001".parse().unwrap(),
            ],
        };
        let saved = agent.set_settings(settings.clone()).await.unwrap();
        assert_eq!(saved.road_open.tcp, [3389, 8080]);
        assert_eq!(saved.road_open.own_tcp, ["7444".parse().unwrap()]);
        assert_eq!(saved.road_open.own_udp, ["49152-65535".parse().unwrap()]);
        let changed = watch(Process::Own);
        assert!(!own.same_channel(&changed));
        assert!(lines.same_channel(&watch(Process::Lines)));
        let options = road.config_for(Process::Own, host).options;
        let rendered = hive_et::config::render(&main, &options).unwrap();
        assert!(
            rendered
                .toml
                .contains(r#"tcp_whitelist = ["3389", "7443", "8080"]"#)
        );
        assert!(rendered.toml.contains(r#"udp_whitelist = ["9", "3389"]"#));
        assert!(rendered.toml.contains(r#"name = "hive_own""#));
        assert!(rendered.toml.contains(r#"ports = ["7444"]"#));
        assert!(rendered.toml.contains(r#"ports = ["49152-65535"]"#));
        for p in [Process::Lines, Process::Relay] {
            assert!(road.config_for(p, host).options.open.is_empty());
        }
        let hb = agent.heartbeat(Default::default()).await.unwrap();
        assert_eq!(hb.road.open_ports, saved.road_open);
        settings.notify_file_arrived = !settings.notify_file_arrived;
        agent.set_settings(settings).await.unwrap();
        assert!(changed.same_channel(&watch(Process::Own)));
        let audit = agent.audit.recent(10, None);
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].kind, AuditKind::RoadPorts);
        assert_eq!(audit[0].actor.as_ref(), Some(&id));
        assert_eq!(
            audit[0].summary,
            "road ports: tcp 3389,8080 udp 3389 own-tcp 7444 own-udp 49152-65535"
        );
        // What the next start reads back, as `Agent::open` does (a second agent cannot
        // open the state while this one keeps it): the same ports, and none once the
        // local port moves onto one of them.
        let stored: LocalSettings =
            serde_json::from_str(&agent.store.kv_get("settings").unwrap().unwrap()).unwrap();
        let reopened = normalize_ports(&agent.cfg, &stored.road_open).unwrap_or_default();
        assert_eq!(reopened, saved.road_open);
        let mut moved = agent.cfg.clone();
        moved.local_port = 3389;
        assert!(
            normalize_ports(&moved, &stored.road_open)
                .unwrap_or_default()
                .is_empty()
        );

        road.stop().await;
        let mut clear = saved;
        clear.road_open = OpenPorts::default();
        agent.set_settings(clear).await.unwrap();
        assert!(road.is_stopped());
        road.start(host).await;
        assert!(!road.is_stopped());
        assert!(!changed.same_channel(&watch(Process::Own)));
        assert!(road.config_for(Process::Own, host).options.open.is_empty());
        road.stop().await;
    }

    #[tokio::test]
    async fn only_accepted_generations_retire_old_credentials_in_their_own_directory() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let r = road(dir.path());
        let work = r.paths.et_work();
        fs::create_dir_all(work.join("lines")).unwrap();
        let mut a = crate::lifecycle_tests::main_road(1);
        a.secure_mode = true;
        r.apply("a1", vec![a.clone()]).await.unwrap();
        let legacy = work.join(credential_file_name("main", 0));
        let old = work.join(credential_file_name("main", 1));
        let current = work.join(credential_file_name("main", 2));
        let unrelated = work.join("settings.json");
        let other = work.join("lines/credentials-cline-test.json");
        for file in [&legacy, &old, &current, &unrelated, &other] {
            fs::write(file, b"{}").unwrap();
        }
        a.generation = 2;
        let mut invalid = a.clone();
        invalid.ipv4.clear();
        assert!(r.apply("a1", vec![invalid]).await.is_err());
        assert!(legacy.exists() && old.exists());
        r.apply("a1", vec![a.clone()]).await.unwrap();
        assert!(!legacy.exists() && !old.exists());
        assert!(current.exists() && other.exists() && unrelated.exists());
        a.generation = 3;
        a.secure_mode = false;
        r.apply("a1", vec![a]).await.unwrap();
        assert!(!current.exists());
        r.stop().await;
    }

    #[tokio::test]
    async fn a_desk_only_device_keeps_its_config_but_never_runs_the_road() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = road(dir.path());
        r.cfg.desk_only = true;
        assert!(!r.apply("b2-7f3a", vec![main(1, "hv-good")]).await.unwrap());
        // Neither 全部恢复 from the chief agent nor the boot fallback starts anything.
        r.start("b2-7f3a").await;
        r.resume("b2-7f3a").await;
        assert!(r.is_stopped() && r.all_sups().is_empty());
        assert_eq!(r.assignments()[0].network_name, "hv-good");
        let st = r.status(None).await;
        assert!(st.mode == RoadMode::Stopped && st.desk_only);
        assert!(
            st.ready(true),
            "an update on such a device counts as healthy"
        );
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

    #[tokio::test]
    async fn road_stop_and_config_change_clear_probe_state() {
        let dir = tempfile::tempdir().unwrap();
        let r = road(dir.path());
        r.apply("b2-7f3a", vec![main(1, "hv-one")]).await.unwrap();

        let peer = hive_proto::DeviceId::parse("a1-0001").unwrap();
        let epoch = r.probe.epoch();
        r.probe.record(epoch, peer.clone(), None);
        r.probe.record(epoch, peer.clone(), None);
        assert!(!r.probe.is_empty());

        // Re-applying the identical rendered config does not restart EasyTier or clear probes.
        assert!(!r.apply("b2-7f3a", vec![main(2, "hv-one")]).await.unwrap());
        assert!(!r.probe.is_empty());

        // Applying a changed config reloads the road and clears stale probe state.
        assert!(r.apply("b2-7f3a", vec![main(3, "hv-two")]).await.unwrap());
        assert!(r.probe.is_empty());

        // Stopping the road also clears probe state.
        let epoch = r.probe.epoch();
        r.probe.record(epoch, peer, Some(42));
        assert!(!r.probe.is_empty());
        r.stop().await;
        assert!(r.probe.is_empty());
    }
}
