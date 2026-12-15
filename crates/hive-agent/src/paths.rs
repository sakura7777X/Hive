//! Where the agent keeps things, and locking those places down.

use std::path::{Path, PathBuf};

use crate::config::AgentConfig;

#[derive(Clone, Debug)]
pub struct Paths {
    pub state: PathBuf,
    pub shelves: PathBuf,
    pub depot: PathBuf,
    pub easytier_dir: PathBuf,
}

impl Paths {
    pub fn resolve(cfg: &AgentConfig) -> Self {
        let state = cfg.state_dir.clone().unwrap_or_else(default_state_dir);
        let shelves = cfg
            .shelves_dir
            .clone()
            .unwrap_or_else(|| state.join("shelves"));
        let depot = cfg.depot_dir.clone().unwrap_or_else(|| {
            if cfg!(unix) && is_privileged() {
                PathBuf::from("/srv/hive/depot")
            } else {
                state.join("depot")
            }
        });
        let easytier_dir = cfg.easytier_dir.clone().unwrap_or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join("easytier")))
                .unwrap_or_else(|| state.join("easytier"))
        });
        Self {
            state,
            shelves,
            depot,
            easytier_dir,
        }
    }

    pub fn device_key(&self) -> PathBuf {
        self.state.join("device.key")
    }
    pub fn enc_key(&self) -> PathBuf {
        self.state.join("enc.key")
    }
    pub fn identity(&self) -> PathBuf {
        self.state.join("identity.json")
    }
    /// Locked by the one process that keeps this state folder (see `Agent::open`).
    pub fn writer_lock(&self) -> PathBuf {
        self.state.join("agent.lock")
    }
    pub fn chain(&self) -> PathBuf {
        self.state.join("chain.json")
    }
    pub fn assignments(&self) -> PathBuf {
        self.state.join("assignments.json")
    }
    pub fn revocations(&self) -> PathBuf {
        self.state.join("revocations.json")
    }
    pub fn directory(&self) -> PathBuf {
        self.state.join("directory.json")
    }
    pub fn database(&self) -> PathBuf {
        self.state.join("agent.db")
    }
    pub fn local_token(&self) -> PathBuf {
        self.state.join("local-api.token")
    }
    pub fn et_work(&self) -> PathBuf {
        self.state.join("et")
    }
    pub fn updates(&self) -> PathBuf {
        self.state.join("updates")
    }
    pub fn uploads_tmp(&self) -> PathBuf {
        self.state.join("uploads")
    }
    pub fn easytier_core(&self) -> PathBuf {
        self.easytier_dir.join(exe("easytier-core"))
    }
    pub fn easytier_cli(&self) -> PathBuf {
        self.easytier_dir.join(exe("easytier-cli"))
    }

    /// Create directories and restrict the state directory to the agent (and admins).
    pub fn prepare(&self) -> std::io::Result<()> {
        for d in [
            &self.state,
            &self.et_work(),
            &self.updates(),
            &self.uploads_tmp(),
        ] {
            std::fs::create_dir_all(d)?;
        }
        harden_dir(&self.state);
        // EasyTier writes its configs and pass cards (credentials.json) here with its own
        // umask; keep the directory owner-only as a second fence (0755 on the real servers).
        harden_dir(&self.et_work());
        Ok(())
    }
}

fn exe(name: &str) -> String {
    if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}

/// Default state directory per OS. Unprivileged runs (development) use the user's data dir.
pub fn default_state_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("HIVE_STATE_DIR") {
        return PathBuf::from(dir);
    }
    if cfg!(windows) {
        PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into()))
            .join("Hive")
    } else if cfg!(target_os = "macos") {
        if is_privileged() {
            PathBuf::from("/Library/Application Support/Hive")
        } else {
            home().join("Library/Application Support/Hive")
        }
    } else if is_privileged() {
        PathBuf::from("/var/lib/hive")
    } else {
        home().join(".local/share/hive")
    }
}

fn home() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Running as root (Unix). On Windows the service runs as SYSTEM; we treat it as privileged.
pub fn is_privileged() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Restrict a directory to its owner (Unix 0700) / SYSTEM + Administrators (Windows).
pub fn harden_dir(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(windows)]
    {
        if !windows_is_elevated() {
            return; // development run as a normal user: leave the user's own ACL alone
        }
        let _ = std::process::Command::new("icacls")
            .arg(dir)
            .args([
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
                "/Q",
            ])
            .output();
    }
}

/// Make one file readable by a local group/user that may use the CLI (the token file).
pub fn share_with_local_users(file: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // 0640: the installer puts the file in group `hive`; members may use the `hive` CLI.
        let _ = std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o640));
    }
    #[cfg(windows)]
    {
        if !windows_is_elevated() {
            return;
        }
        // Interactive users (the owner at the desktop) may read the token; services may not.
        let _ = std::process::Command::new("icacls")
            .arg(file)
            .args(["/grant", "*S-1-5-4:(R)", "/Q"])
            .output();
    }
}

#[cfg(windows)]
fn windows_is_elevated() -> bool {
    // `net session` only succeeds with administrator rights.
    std::process::Command::new("net")
        .arg("session")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Write a file atomically with owner-only permissions.
pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp-write");
    let mut file = std::fs::File::create(&tmp)?;
    file.write_all(data)?;
    // On disk before it takes the old file's place: after a power cut the name holds the
    // old contents or the new ones, never a half-written or empty file.
    file.sync_all()?;
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)
}
