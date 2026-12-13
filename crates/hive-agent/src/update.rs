//! Signed updates (plan §13, decision D-10).
//!
//! - Only artifacts listed in a manifest signed by the **update key** are installed. The
//!   update public key is built into the binary (`HIVE_UPDATE_PUBKEY` at compile time) or
//!   set in `agent.toml`; the private key lives only in CI secrets.
//! - Non-owner devices install when idle; the owner's devices only show "new version".
//! - Swap: download → verify → keep the old binary as `.old` → replace → restart.
//!   The new process must mark itself healthy within 2 minutes (local self-check only —
//!   not dependent on the desk); after 3 failed starts it puts the old binary back.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use hive_proto::ids::Role;
use hive_proto::release::{Artifact, Package, ReleaseManifest, RolloutOrder, UpdateApplyParams};
use hive_proto::signed::Signed;
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::agent::{AGENT_VERSION, Agent};

/// Built-in update key (`ed25519:…`), set by CI when building releases.
pub const BUILTIN_UPDATE_KEY: Option<&str> = option_env!("HIVE_UPDATE_PUBKEY");

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct UpdateState {
    from: String,
    to: String,
    started_at: i64,
    attempts: u32,
    healthy: bool,
}

fn state_path(agent: &Agent) -> PathBuf {
    agent.paths.updates().join("state.json")
}

fn target_triple() -> &'static str {
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "x86_64-unknown-linux-musl"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        "aarch64-unknown-linux-musl"
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        "x86_64-pc-windows-msvc"
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "aarch64-apple-darwin"
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        "x86_64-apple-darwin"
    } else {
        "unknown"
    }
}

fn my_package() -> Package {
    if cfg!(feature = "manage") {
        Package::Full
    } else {
        Package::Compact
    }
}

/// Verify a manifest with the update key.
pub fn verify_manifest(m: &Signed<ReleaseManifest>) -> anyhow::Result<ReleaseManifest> {
    let key = BUILTIN_UPDATE_KEY
        .ok_or_else(|| anyhow::anyhow!("this build has no update key; updates are disabled"))?;
    let key = hive_proto::PublicKey::parse(key)?;
    Ok(hive_crypto::verify_by(m, &key)?)
}

fn pick(m: &ReleaseManifest) -> Option<Artifact> {
    m.artifacts
        .iter()
        .find(|a| a.target == target_triple() && a.package == my_package())
        .cloned()
}

fn newer(candidate: &str) -> bool {
    newer_than(candidate, AGENT_VERSION)
}

fn newer_than(candidate: &str, current: &str) -> bool {
    let (Ok(next), Ok(running)) = (Version::parse(candidate), Version::parse(current)) else {
        return false;
    };
    // A stable installation never opts into prereleases. Build metadata has no precedence.
    (next.pre.is_empty() || !running.pre.is_empty()) && next.cmp_precedence(&running).is_gt()
}

/// The desk says an update is available for us.
pub async fn offer(
    agent: &Arc<Agent>,
    manifest: Signed<ReleaseManifest>,
    _order: Signed<RolloutOrder>,
) {
    let m = match verify_manifest(&manifest) {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!("ignored an update offer: {e}");
            return;
        }
    };
    if !newer(&m.version) || pick(&m).is_none() {
        return;
    }
    let _ = agent.store.kv_set(
        "update_offer",
        &serde_json::to_string(&manifest).unwrap_or_default(),
    );
    let role = agent.identity().and_then(|i| i.role());
    if role == Some(Role::X) {
        agent.notify(
            hive_proto::ws::NotifyLevel::Info,
            "update",
            "新版本可用",
            format!(
                "{}：{}",
                m.version,
                m.notes.chars().take(200).collect::<String>()
            ),
        );
        return; // the owner decides (plan §13.3)
    }
    let agent = agent.clone();
    tokio::spawn(async move { install_when_idle(agent, manifest).await });
}

/// A letter asked us to update (A → its devices, B → its C).
pub async fn apply_request(
    agent: &Arc<Agent>,
    _c: &crate::dispatch::Checked,
    p: UpdateApplyParams,
) -> Result<(serde_json::Value, Option<Vec<u8>>), hive_proto::envelope::ErrorBody> {
    use crate::dispatch::err;
    use hive_proto::envelope::ErrorCode;
    let m = verify_manifest(&p.manifest).map_err(|e| err(ErrorCode::Forbidden, e.to_string()))?;
    if !newer(&m.version) {
        return Ok((serde_json::json!({ "status": "already up to date" }), None));
    }
    if agent.identity().and_then(|i| i.role()) == Some(Role::X) {
        let _ = agent.store.kv_set(
            "update_offer",
            &serde_json::to_string(&p.manifest).unwrap_or_default(),
        );
        return Ok((
            serde_json::json!({ "status": "offered to the owner" }),
            None,
        ));
    }
    let agent = agent.clone();
    let manifest = p.manifest.clone();
    tokio::spawn(async move { install_when_idle(agent, manifest).await });
    Ok((serde_json::json!({ "status": "scheduled" }), None))
}

/// Idle = nothing transferring/running and CPU calm (plan §13.2), checked every minute.
async fn install_when_idle(agent: Arc<Agent>, manifest: Signed<ReleaseManifest>) {
    loop {
        let busy = agent.busy.snapshot();
        let cpu = agent
            .last_metrics
            .lock()
            .ok()
            .and_then(|m| m.as_ref().map(|m| m.cpu_pct))
            .unwrap_or(0.0);
        if busy.transfers == 0 && busy.execs == 0 && busy.shells == 0 && cpu < 30.0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    }
    if let Err(e) = install(&agent, &manifest).await {
        tracing::error!("update failed: {e}");
        agent.notify(
            hive_proto::ws::NotifyLevel::Warning,
            "update_failed",
            "更新失败",
            e.to_string(),
        );
    }
}

/// The owner clicked "update now" in the desktop app.
pub async fn install_offered(agent: &Arc<Agent>) -> anyhow::Result<()> {
    let text = agent
        .store
        .kv_get("update_offer")?
        .ok_or_else(|| anyhow::anyhow!("no update available"))?;
    let manifest: Signed<ReleaseManifest> = serde_json::from_str(&text)?;
    install(agent, &manifest).await
}

/// Download, verify, swap, restart.
pub async fn install(agent: &Arc<Agent>, manifest: &Signed<ReleaseManifest>) -> anyhow::Result<()> {
    let m = verify_manifest(manifest)?;
    let art = pick(&m).ok_or_else(|| anyhow::anyhow!("no build for this machine"))?;
    let dir = agent.paths.updates();
    std::fs::create_dir_all(&dir)?;
    let download = dir.join(format!("hive-agent-{}.download", m.version));
    let bytes = reqwest::Client::new()
        .get(&art.url)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    anyhow::ensure!(bytes.len() as u64 == art.size, "size mismatch");
    anyhow::ensure!(
        hex::encode(Sha256::digest(&bytes)).eq_ignore_ascii_case(&art.sha256),
        "hash mismatch"
    );
    std::fs::write(&download, &bytes)?;
    let exe = std::env::current_exe()?;
    swap_binary(&exe, &download)?;
    let st = UpdateState {
        from: AGENT_VERSION.into(),
        to: m.version.clone(),
        started_at: crate::now(),
        attempts: 0,
        healthy: false,
    };
    std::fs::write(state_path(agent), serde_json::to_vec(&st)?)?;
    agent.audit.record(
        hive_proto::audit::AuditKind::Update,
        None,
        None,
        format!("updating {} → {}", AGENT_VERSION, m.version),
        serde_json::Value::Null,
    );
    tracing::info!("update installed; restarting into {}", m.version);
    // The service manager restarts us with the new binary.
    std::process::exit(0);
}

fn swap_binary(exe: &Path, new: &Path) -> anyhow::Result<()> {
    let old = exe.with_extension("old");
    let _ = std::fs::remove_file(&old);
    std::fs::rename(exe, &old)?; // allowed on Windows even while running
    if let Err(e) = std::fs::rename(new, exe) {
        let _ = std::fs::rename(&old, exe);
        return Err(e.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(exe, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

/// Call at startup: count the attempt, roll back after repeated failures.
pub fn startup_check(agent: &Agent) {
    let p = state_path(agent);
    let Ok(text) = std::fs::read_to_string(&p) else {
        return;
    };
    let Ok(mut st) = serde_json::from_str::<UpdateState>(&text) else {
        return;
    };
    if st.healthy {
        return;
    }
    st.attempts += 1;
    if st.attempts > 3 {
        tracing::error!(
            "update to {} keeps failing; rolling back to {}",
            st.to,
            st.from
        );
        if let Ok(exe) = std::env::current_exe() {
            let old = exe.with_extension("old");
            if old.exists() {
                let failed = exe.with_extension("failed");
                let _ = std::fs::rename(&exe, &failed);
                let _ = std::fs::rename(&old, &exe);
            }
        }
        let _ = std::fs::remove_file(&p);
        agent.audit.record(
            hive_proto::audit::AuditKind::Rollback,
            None,
            None,
            format!("rolled back from {}", st.to),
            serde_json::Value::Null,
        );
        std::process::exit(1);
    }
    let _ = std::fs::write(&p, serde_json::to_vec(&st).unwrap_or_default());
}

/// Self-check passed (identity loaded, road started, local API up): keep this version.
pub fn mark_healthy(agent: &Agent) {
    let p = state_path(agent);
    if let Ok(text) = std::fs::read_to_string(&p)
        && let Ok(mut st) = serde_json::from_str::<UpdateState>(&text)
        && !st.healthy
    {
        st.healthy = true;
        let _ = std::fs::write(&p, serde_json::to_vec(&st).unwrap_or_default());
        tracing::info!("update to {} is healthy", st.to);
        agent.notify(
            hive_proto::ws::NotifyLevel::Info,
            "update_done",
            "已更新",
            format!("{} → {}", st.from, st.to),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare() {
        assert!(newer("99.0.0"));
        assert!(!newer("0.0.1"));
        assert!(!newer(AGENT_VERSION));
    }

    #[test]
    fn stable_channel_respects_semver_precedence() {
        for candidate in [
            "0.1.0-rc.1",
            "1.0.0-beta",
            "0.1.0+build.2",
            "99.x.0",
            "02.0.0",
        ] {
            assert!(!newer_than(candidate, "0.1.0"));
        }
        assert!(newer_than("0.1.0-rc.10", "0.1.0-rc.2"));
        assert!(newer_than("0.1.0", "0.1.0-rc.10"));
        assert!(!newer_than("1.0.0", "invalid"));
    }
}
