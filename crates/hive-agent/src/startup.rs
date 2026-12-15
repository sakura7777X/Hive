//! D-10: keep the recovery journal beside the executable, not behind config or SQLite.

use std::fs;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use anyhow::{Result, ensure};
use hive_proto::Role;
use hive_proto::heartbeat::{RoadMode, RoadStatus};
use serde::{Deserialize, Serialize};

use crate::agent::{AGENT_VERSION, Agent};

#[derive(Serialize, Deserialize)]
struct Pending {
    from: String,
    to: String,
    old_hash: String,
    started_at: i64,
    attempts: u32,
    #[serde(default)]
    order_id: Option<hive_proto::Nonce>,
}

pub(crate) fn rollback_order() -> Option<hive_proto::Nonce> {
    let path = std::env::current_exe().ok()?.with_extension("rollback");
    let p: Pending = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    (p.from == AGENT_VERSION).then_some(p.order_id).flatten()
}

impl Pending {
    fn save(&self, exe: &Path) -> Result<()> {
        crate::paths::write_private(&exe.with_extension("pending"), &serde_json::to_vec(self)?)?;
        Ok(())
    }

    fn remaining(&self, now: i64) -> Duration {
        Duration::from_secs(120_u64.saturating_sub(now.abs_diff(self.started_at)))
    }

    fn restore(&self, exe: &Path) -> Result<()> {
        let old = exe.with_extension("old");
        ensure!(hash(&old)? == self.old_hash, "invalid rollback copy");
        replace(exe, &old, "failed")?;
        ensure!(hash(exe)? == self.old_hash, "rollback verification failed");
        fs::rename(
            exe.with_extension("pending"),
            exe.with_extension("rollback"),
        )?;
        Ok(())
    }
}

fn hash(file: &Path) -> Result<String> {
    Ok(hive_crypto::sha256_hex(&fs::read(file)?))
}

fn replace(exe: &Path, next: &Path, backup: &str) -> Result<()> {
    let previous = exe.with_extension(backup);
    fs::rename(exe, &previous)?;
    if let Err(e) = fs::rename(next, exe) {
        fs::rename(previous, exe)?;
        return Err(e.into());
    }
    Ok(())
}

pub(crate) fn activate(
    exe: &Path,
    next: &Path,
    version: &str,
    now: i64,
    order_id: Option<hive_proto::Nonce>,
) -> Result<()> {
    ensure!(
        !exe.with_extension("pending").try_exists()?,
        "update pending"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(next, fs::Permissions::from_mode(0o755))?;
    }
    let pending = Pending {
        from: AGENT_VERSION.into(),
        to: version.into(),
        old_hash: hash(exe)?,
        started_at: now,
        attempts: 0,
        order_id,
    };
    pending.save(exe)?;
    if let Err(e) = replace(exe, next, "old") {
        if hash(exe)? == pending.old_hash {
            fs::remove_file(exe.with_extension("pending"))?;
        }
        return Err(e);
    }
    Ok(())
}

fn attempt(exe: &Path, current: &str, now: i64) -> Result<Option<Pending>> {
    let path = exe.with_extension("pending");
    if !path.try_exists()? {
        return Ok(None);
    }
    let mut p: Pending = serde_json::from_slice(&fs::read(&path)?)?;
    if current == p.from && hash(exe)? == p.old_hash {
        // Interrupted before activation, or just after restoring the known good copy.
        fs::rename(path, exe.with_extension("rollback"))?;
        return Ok(None);
    }
    p.attempts = p.attempts.saturating_add(1);
    p.save(exe)?;
    if current != p.to || p.attempts > 3 || p.remaining(now).is_zero() {
        p.restore(exe)?;
        anyhow::bail!("update rolled back; restart required");
    }
    Ok(Some(p))
}

pub struct Trial(mpsc::Sender<Arc<Agent>>);

/// Called before config, runtime or database initialization on both service paths.
pub fn begin() -> Result<Option<Trial>> {
    let exe = std::env::current_exe()?;
    let Some(p) = attempt(&exe, AGENT_VERSION, crate::now())? else {
        return Ok(None);
    };
    let deadline = Instant::now() + p.remaining(crate::now());
    let (tx, rx) = mpsc::channel::<Arc<Agent>>();
    // A blocked runtime must not disable the deadline. Only this thread finishes the trial.
    std::thread::Builder::new().spawn(move || {
        let result = rx.recv_timeout(deadline.saturating_duration_since(Instant::now()));
        if matches!(result, Err(mpsc::RecvTimeoutError::Disconnected)) {
            // Don't race an early process exit. A hung shutdown still has a deadline.
            std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
        }
        if let Ok(agent) = result
            && Instant::now() < deadline
            && !p.remaining(crate::now()).is_zero()
            && fs::remove_file(exe.with_extension("pending")).is_ok()
        {
            agent.confirmed.store(true, Ordering::Release);
            crate::update::reconcile(&agent);
            agent.update_ready.notify_one();
            agent.notify(
                hive_proto::ws::NotifyLevel::Info,
                "update_done",
                "已更新",
                format!("{} → {}", p.from, p.to),
            );
            return;
        }
        if p.restore(&exe).is_err() {
            tracing::error!("rollback incomplete; retaining recovery journal");
        }
        std::process::exit(1);
    })?;
    Ok(Some(Trial(tx)))
}

fn ready(
    bound: bool,
    role: Role,
    road: &RoadStatus,
    mut expected: impl Iterator<Item = String>,
) -> bool {
    bound
        && (road.mode == RoadMode::Stopped
            || (road.ready(role != Role::C)
                && expected.all(|id| road.networks.iter().any(|n| n.id == id))))
}

/// May the running version stay? A desk-only device has no other line: a new version that
/// cannot open it must be rolled back, or nobody could ever repair the device.
fn reachable(trial: bool, desk_only: bool, desk_connected: bool) -> bool {
    !trial || !desk_only || desk_connected
}

pub(crate) async fn self_check(agent: Arc<Agent>, trial: Option<Trial>) {
    loop {
        if let Some(mut id) = agent.identity()
            && let Some(chain) = id.chain.clone()
            && let Some(set) = agent.revocations.read().ok().map(|s| s.clone())
            && id.install_chain(chain, &set, crate::now()).is_ok()
            && let Some(role) = id.role()
        {
            let road = agent.road_status().await;
            if ready(
                agent.local_bound.load(Ordering::Acquire),
                role,
                &road,
                agent.road.assignments().into_iter().map(|a| a.id),
            ) && reachable(
                trial.is_some(),
                agent.cfg.desk_only,
                agent.desk.is_connected(),
            ) {
                if let Some(trial) = trial {
                    let _ = trial.0.send(agent);
                } else {
                    agent.confirmed.store(true, Ordering::Release);
                    agent.update_ready.notify_one();
                }
                return;
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn early_crashes_and_deadline_restore_before_config() {
        for starts in [0, 3] {
            let tmp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
            let exe = tmp.path().join("dummy");
            let next = tmp.path().join("new");
            fs::write(&exe, b"old").unwrap();
            fs::write(&next, b"candidate").unwrap();
            activate(&exe, &next, "1.0.0", 100, None).unwrap();
            for n in 1..=starts {
                let p = attempt(&exe, "1.0.0", 110).unwrap().unwrap();
                assert_eq!(p.attempts, n);
                assert_eq!(p.remaining(219), Duration::from_secs(1));
            }
            assert!(attempt(&exe, "1.0.0", if starts == 0 { 220 } else { 111 }).is_err());
            assert_eq!(fs::read(&exe).unwrap(), b"old");
            assert!(!exe.with_extension("pending").exists());
        }
    }

    #[test]
    fn broken_backup_preserves_journal_and_candidate() {
        let tmp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let exe = tmp.path().join("dummy");
        let next = tmp.path().join("new");
        fs::write(&exe, b"old").unwrap();
        fs::write(&next, b"candidate").unwrap();
        activate(&exe, &next, "1.0.0", 100, None).unwrap();
        fs::write(exe.with_extension("old"), b"broken").unwrap();
        assert!(attempt(&exe, "1.0.0", 220).is_err());
        assert!(exe.with_extension("pending").exists());
        assert_eq!(fs::read(&exe).unwrap(), b"candidate");
    }

    #[test]
    fn failed_bind_or_missing_road_cannot_confirm() {
        let mut road = RoadStatus {
            mode: RoadMode::Tun,
            networks: vec![],
            et_version: None,
            open_ports: Default::default(),
            desk_only: false,
        };
        assert!(!ready(true, Role::B, &road, std::iter::empty()));
        road.mode = RoadMode::Stopped;
        assert!(!ready(false, Role::B, &road, std::iter::empty()));
        assert!(ready(true, Role::B, &road, std::iter::empty()));
    }

    #[test]
    fn a_desk_only_device_keeps_a_new_version_only_if_it_reaches_the_desk() {
        assert!(!reachable(true, true, false));
        assert!(reachable(true, true, true));
        // Every other case stays independent of the desk (D-10).
        for (trial, desk_only) in [(false, true), (true, false), (false, false)] {
            assert!(reachable(trial, desk_only, false));
        }
    }
}
