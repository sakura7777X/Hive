//! `agent.toml`: per-machine settings written by the installer. Nothing secret lives here.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoTun {
    /// Use a virtual adapter if this machine allows it, otherwise no-TUN mode.
    #[default]
    Auto,
    Always,
    Never,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentConfig {
    /// Keys, badge, database. Default per OS (see `paths`).
    pub state_dir: Option<PathBuf>,
    /// The owner's `Hive` folder (Public, Clients, Inbox). Default: `<state>/shelves`.
    pub shelves_dir: Option<PathBuf>,
    /// Depot directory on D machines.
    pub depot_dir: Option<PathBuf>,
    /// Directory with `easytier-core` and `easytier-cli`. Default: `<exe dir>/easytier`.
    pub easytier_dir: Option<PathBuf>,
    pub peer_port: u16,
    pub local_port: u16,
    pub rpc_port: u16,
    pub no_tun: NoTun,
    /// Never run the road: commands, files and requests go through the front desk (HTTPS
    /// 443) only. For machines that cannot join a network of their own, such as agent
    /// sandboxes. Such a device cannot have clients (C) or be one.
    pub desk_only: bool,
    /// Linux: run remote commands as this user instead of root (unless full access asks otherwise).
    pub exec_user: Option<String>,
    /// Optional local command run when a new request lands in this device's inbox (D-05).
    pub wake_hook: Option<String>,
    pub log_level: String,
    /// EasyTier hostname of our VPS (for path classification).
    pub vps_hostname: Option<String>,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            state_dir: None,
            shelves_dir: None,
            depot_dir: None,
            easytier_dir: None,
            peer_port: hive_proto::limits::PEER_API_PORT,
            local_port: hive_proto::limits::LOCAL_API_PORT,
            rpc_port: 15888,
            no_tun: NoTun::Auto,
            desk_only: false,
            exec_user: None,
            wake_hook: None,
            log_level: "info".into(),
            vps_hostname: None,
        }
    }
}

impl AgentConfig {
    /// Load from `path` if it exists, otherwise defaults.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => Ok(toml::from_str(&text)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Default config file location per OS.
    pub fn default_path() -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into()))
                .join("Hive")
                .join("agent.toml")
        } else if cfg!(target_os = "macos") {
            PathBuf::from("/Library/Application Support/Hive/agent.toml")
        } else {
            PathBuf::from("/etc/hive/agent.toml")
        }
    }
}
