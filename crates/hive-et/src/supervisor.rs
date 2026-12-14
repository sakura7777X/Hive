//! Runs one `easytier-core` process and keeps it alive. A device has one supervisor for its
//! networks (decision D-19); the VPS has a second one for its standby relay while the fallback
//! is on (D-07, revised).
//!
//! - One network → `easytier-core -c <file>`; several (a B with private lines) →
//!   `--config-dir <dir>`. EasyTier cannot add a network at runtime, so any change to the
//!   rendered set restarts the process (lab §9).
//! - Secrets travel only in the child's environment; output is scrubbed before logging.
//! - Crashes are restarted with backoff 1 s → 60 s; the delay resets once a child has run
//!   for `STABLE_AFTER`. `stop()` (一键断开) keeps it down until
//!   `start()`; the agent's link to the front desk is unaffected.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hive_proto::net::NetworkAssignment;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot, watch};

use crate::cli::EtCli;
use crate::config::{NodeOptions, RenderedNetwork, render_all};
use crate::{EtError, scrub};

/// Where things are and how to run them.
#[derive(Clone, Debug)]
pub struct SupervisorConfig {
    pub core_bin: PathBuf,
    pub cli_bin: PathBuf,
    /// Private directory for generated configs (only the agent may read it).
    pub work_dir: PathBuf,
    /// RPC portal port on 127.0.0.1.
    pub rpc_port: u16,
    pub options: NodeOptions,
}

/// What the supervisor is doing (observable by the agent and the UI).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoadState {
    pub running: bool,
    pub stopped_on_purpose: bool,
    pub pid: Option<u32>,
    pub restarts: u32,
    pub last_error: Option<String>,
    /// Instance names currently configured.
    pub instances: Vec<String>,
}

enum Cmd {
    Apply(
        Vec<NetworkAssignment>,
        oneshot::Sender<Result<bool, EtError>>,
    ),
    Stop(oneshot::Sender<()>),
    Start(oneshot::Sender<()>),
}

/// Handle to the background supervisor task.
#[derive(Clone)]
pub struct Supervisor {
    tx: mpsc::Sender<Cmd>,
    state: watch::Receiver<RoadState>,
    cfg: Arc<SupervisorConfig>,
    recent_output: Arc<Mutex<VecDeque<String>>>,
}

impl Supervisor {
    /// Start supervising with the last known assignments (plan §8.2: don't wait for the desk).
    pub fn spawn(cfg: SupervisorConfig, initial: Vec<NetworkAssignment>) -> Self {
        let (tx, rx) = mpsc::channel(16);
        let (state_tx, state_rx) = watch::channel(RoadState::default());
        let cfg = Arc::new(cfg);
        let recent = Arc::new(Mutex::new(VecDeque::with_capacity(64)));
        let task = Task {
            cfg: cfg.clone(),
            rx,
            state: state_tx,
            rendered: Vec::new(),
            child: None,
            started: None,
            stopped: false,
            backoff: Duration::from_secs(1),
            recent: recent.clone(),
        };
        tokio::spawn(task.run(initial));
        Self {
            tx,
            state: state_rx,
            cfg,
            recent_output: recent,
        }
    }

    /// Replace the set of networks. Returns `true` if EasyTier had to restart.
    pub async fn apply(&self, list: Vec<NetworkAssignment>) -> Result<bool, EtError> {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(Cmd::Apply(list, tx)).await.is_err() {
            return Err(EtError::InvalidAssignment("supervisor stopped".into()));
        }
        rx.await.unwrap_or(Ok(false))
    }

    /// Stop the road on purpose (一键断开). The agent keeps talking to the desk.
    pub async fn stop(&self) {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(Cmd::Stop(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }

    /// Undo `stop()`.
    pub async fn start(&self) {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(Cmd::Start(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }

    pub fn state(&self) -> RoadState {
        self.state.borrow().clone()
    }

    pub fn watch(&self) -> watch::Receiver<RoadState> {
        self.state.clone()
    }

    /// CLI handle for one instance (`main`, `cline-…`).
    pub fn cli(&self, instance: &str) -> EtCli {
        EtCli::new(
            &self.cfg.cli_bin,
            format!("127.0.0.1:{}", self.cfg.rpc_port),
        )
        .instance(instance)
    }

    /// Last lines EasyTier printed, already scrubbed of secrets.
    pub fn recent_output(&self) -> Vec<String> {
        self.recent_output
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }
}

/// A child that ran this long without exiting counts as healthy again: the restart delay
/// goes back to one second (review F-20).
const STABLE_AFTER: Duration = Duration::from_secs(30);

struct Task {
    cfg: Arc<SupervisorConfig>,
    rx: mpsc::Receiver<Cmd>,
    state: watch::Sender<RoadState>,
    rendered: Vec<RenderedNetwork>,
    child: Option<Child>,
    /// When the current child was started.
    started: Option<tokio::time::Instant>,
    stopped: bool,
    backoff: Duration,
    recent: Arc<Mutex<VecDeque<String>>>,
}

impl Task {
    async fn run(mut self, initial: Vec<NetworkAssignment>) {
        kill_stale(&self.cfg.work_dir).await;
        match render_all(&initial, &self.cfg.options) {
            Ok(r) => self.rendered = r,
            Err(e) => self.set_error(e.to_string()),
        }
        loop {
            if !self.stopped && !self.rendered.is_empty() && self.child.is_none() {
                match self.start_child().await {
                    Ok(()) => {}
                    Err(e) => {
                        self.set_error(e.to_string());
                        let wait = self.backoff;
                        self.backoff = (self.backoff * 2).min(Duration::from_secs(60));
                        if self.wait_or_cmd(wait).await {
                            return;
                        }
                        continue;
                    }
                }
            }
            let exited = async {
                match self.child.as_mut() {
                    Some(c) => c.wait().await.ok(),
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                status = exited => {
                    self.child = None;
                    let ran = self.started.take().map(|t| t.elapsed());
                    let (wait, next) = restart_delay(self.backoff, ran);
                    self.backoff = next;
                    self.update(|s| { s.running = false; s.pid = None; s.restarts += 1; });
                    self.set_error(format!("easytier-core exited ({status:?}), restarting"));
                    if self.wait_or_cmd(wait).await {
                        return;
                    }
                }
                cmd = self.rx.recv() => {
                    match cmd {
                        None => { self.kill_child().await; return; }
                        Some(c) => self.handle(c).await,
                    }
                }
            }
        }
    }

    /// Sleep, but keep serving commands. Returns true when the handle was dropped.
    async fn wait_or_cmd(&mut self, d: Duration) -> bool {
        let sleep = tokio::time::sleep(d);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                _ = &mut sleep => return false,
                cmd = self.rx.recv() => match cmd {
                    None => { self.kill_child().await; return true; }
                    Some(c) => { self.handle(c).await; if self.child.is_none() && !self.stopped { return false; } }
                }
            }
        }
    }

    async fn handle(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Apply(list, reply) => {
                let res = match render_all(&list, &self.cfg.options) {
                    Err(e) => Err(e),
                    Ok(new) => {
                        if new == self.rendered {
                            Ok(false)
                        } else {
                            self.rendered = new;
                            self.kill_child().await;
                            self.backoff = Duration::from_secs(1);
                            Ok(true)
                        }
                    }
                };
                let _ = reply.send(res);
            }
            Cmd::Stop(reply) => {
                self.stopped = true;
                self.kill_child().await;
                self.update(|s| s.stopped_on_purpose = true);
                let _ = reply.send(());
            }
            Cmd::Start(reply) => {
                self.stopped = false;
                self.update(|s| s.stopped_on_purpose = false);
                let _ = reply.send(());
            }
        }
    }

    fn update(&self, f: impl FnOnce(&mut RoadState)) {
        self.state.send_modify(f);
    }

    fn set_error(&self, e: String) {
        tracing::warn!(target: "hive_et", "{e}");
        self.update(|s| s.last_error = Some(e));
    }

    async fn kill_child(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(10), c.wait()).await;
        }
        let _ = tokio::fs::remove_file(self.cfg.work_dir.join("easytier.pid")).await;
        self.update(|s| {
            s.running = false;
            s.pid = None;
        });
    }

    async fn start_child(&mut self) -> Result<(), EtError> {
        if !self.cfg.core_bin.exists() {
            return Err(EtError::BinaryMissing(self.cfg.core_bin.clone()));
        }
        let conf_dir = self.cfg.work_dir.join("conf.d");
        tokio::fs::create_dir_all(&conf_dir).await?;
        // Remove stale configs, then write the current set.
        let mut rd = tokio::fs::read_dir(&conf_dir).await?;
        while let Some(e) = rd.next_entry().await? {
            if e.path().extension().is_some_and(|x| x == "toml") {
                let _ = tokio::fs::remove_file(e.path()).await;
            }
        }
        for r in &self.rendered {
            write_private(&conf_dir.join(&r.file_name), r.toml.as_bytes()).await?;
        }

        let mut c = Command::new(&self.cfg.core_bin);
        if self.rendered.len() == 1 {
            c.arg("-c").arg(conf_dir.join(&self.rendered[0].file_name));
        } else {
            c.arg("--config-dir").arg(&conf_dir);
        }
        c.arg("-r")
            .arg(format!("127.0.0.1:{}", self.cfg.rpc_port))
            .arg("--rpc-portal-whitelist")
            .arg("127.0.0.1/32")
            // Errors only: at `warn` v2.6.4 logs every relayed packet in secure mode
            // ("packet is already encrypted", ~50 lines/s with raw bytes) and every
            // reconnect attempt (lab: docs/findings/easytier-netns-lab.md §3, §7).
            .arg("--console-log-level")
            .arg("error");
        if let Some(cred) = self.rendered.iter().find(|r| r.uses_credential) {
            c.arg("--network-name").arg(&cred.network_name);
        }
        for r in &self.rendered {
            for (k, v) in &r.env {
                c.env(k, v.as_str());
            }
        }
        c.current_dir(&self.cfg.work_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        {
            c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        let mut child = c.spawn().map_err(|source| EtError::Spawn {
            what: "easytier-core",
            source,
        })?;
        let pid = child.id();
        if let Some(pid) = pid {
            let _ = write_private(
                &self.cfg.work_dir.join("easytier.pid"),
                pid.to_string().as_bytes(),
            )
            .await;
        }
        for stream in [
            child
                .stdout
                .take()
                .map(|s| Box::new(s) as Box<dyn tokio::io::AsyncRead + Unpin + Send>),
            child
                .stderr
                .take()
                .map(|s| Box::new(s) as Box<dyn tokio::io::AsyncRead + Unpin + Send>),
        ]
        .into_iter()
        .flatten()
        {
            let recent = self.recent.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stream).lines();
                // EasyTier logs every reconnect attempt (once a second per unreachable
                // peer, e.g. the standby relay while it is off); keep one copy so the
                // ring still shows something else.
                let mut keys: VecDeque<String> = VecDeque::with_capacity(16);
                while let Ok(Some(line)) = lines.next_line().await {
                    let mut clean = scrub(&line).trim_end().to_string();
                    if clean.len() > 400 {
                        let cut = (0..=400)
                            .rev()
                            .find(|&i| clean.is_char_boundary(i))
                            .unwrap_or(0);
                        clean.truncate(cut);
                        clean.push('…');
                    }
                    tracing::debug!(target: "easytier", "{clean}");
                    let key = repeat_key(&clean);
                    if keys.contains(&key) {
                        continue;
                    }
                    if keys.len() >= 16 {
                        keys.pop_front();
                    }
                    keys.push_back(key);
                    if let Ok(mut q) = recent.lock() {
                        if q.len() >= 50 {
                            q.pop_front();
                        }
                        q.push_back(clean);
                    }
                }
            });
        }
        self.child = Some(child);
        self.started = Some(tokio::time::Instant::now());
        let instances = self
            .rendered
            .iter()
            .map(|r| r.instance_name.clone())
            .collect();
        self.update(|s| {
            s.running = true;
            s.pid = pid;
            s.instances = instances;
            s.last_error = None;
        });
        Ok(())
    }
}

/// How long to wait before restarting a child that exited after running for `ran`, and the
/// delay to use after that: doubling up to a minute, back to one second after a stable run.
fn restart_delay(current: Duration, ran: Option<Duration>) -> (Duration, Duration) {
    let wait = if ran.is_some_and(|r| r >= STABLE_AFTER) {
        Duration::from_secs(1)
    } else {
        current
    };
    (wait, (wait * 2).min(Duration::from_secs(60)))
}

/// A log line with its numbers removed: repeats of the same message (other timestamp,
/// counter or attempt) share a key.
fn repeat_key(line: &str) -> String {
    line.chars().filter(|c| !c.is_ascii_digit()).collect()
}

/// Write a file readable only by the current user (0600 on Unix; inherits the protected
/// directory's ACL on Windows — the agent creates its state dir with admin-only access).
pub async fn write_private(path: &Path, data: &[u8]) -> Result<(), EtError> {
    let tmp = path.with_extension("tmp");
    tokio::fs::write(&tmp, data).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).await?;
    }
    tokio::fs::rename(&tmp, path).await?;
    Ok(())
}

/// If a previous agent died and left its easytier-core running, stop it (only if the pid
/// still belongs to an easytier-core process).
async fn kill_stale(work_dir: &Path) {
    let pid_file = work_dir.join("easytier.pid");
    let Ok(text) = tokio::fs::read_to_string(&pid_file).await else {
        return;
    };
    let Ok(pid) = text.trim().parse::<u32>() else {
        return;
    };
    if is_easytier(pid).await {
        tracing::warn!(target: "hive_et", "stopping leftover easytier-core pid {pid}");
        #[cfg(unix)]
        let _ = Command::new("kill").arg(pid.to_string()).status().await;
        #[cfg(windows)]
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F"])
            .creation_flags(0x0800_0000)
            .status()
            .await;
    }
    let _ = tokio::fs::remove_file(pid_file).await;
}

async fn is_easytier(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        tokio::fs::read_to_string(format!("/proc/{pid}/comm"))
            .await
            .map(|s| s.trim().starts_with("easytier-core"))
            .unwrap_or(false)
    }
    #[cfg(windows)]
    {
        let out = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
            .creation_flags(0x0800_0000)
            .output()
            .await;
        out.map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .to_ascii_lowercase()
                .contains("easytier-core")
        })
        .unwrap_or(false)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let out = Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "comm="])
            .output()
            .await;
        out.map(|o| String::from_utf8_lossy(&o.stdout).contains("easytier-core"))
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn missing_binary_is_reported_not_fatal() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = SupervisorConfig {
            core_bin: dir.path().join("nope-easytier-core"),
            cli_bin: dir.path().join("nope-easytier-cli"),
            work_dir: dir.path().to_path_buf(),
            rpc_port: 15999,
            options: NodeOptions::new("x1-0001", false, 7443),
        };
        let sup = Supervisor::spawn(cfg, vec![]);
        // nothing to run yet
        assert!(!sup.state().running);
        sup.stop().await;
        assert!(sup.state().stopped_on_purpose);
        sup.start().await;
        assert!(!sup.state().stopped_on_purpose);
    }

    #[test]
    fn crash_loops_back_off_and_stable_runs_reset() {
        let quick = Some(Duration::from_millis(200));
        let mut delay = Duration::from_secs(1);
        let mut waits = vec![];
        for _ in 0..8 {
            let (wait, next) = restart_delay(delay, quick);
            waits.push(wait.as_secs());
            delay = next;
        }
        assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60, 60]);
        let (wait, next) = restart_delay(delay, Some(STABLE_AFTER));
        assert_eq!((wait.as_secs(), next.as_secs()), (1, 2));
    }
}
