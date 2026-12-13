//! Signed updates (plan §13, decision D-10).
//!
//! - Only artifacts listed in a manifest signed by the **update key** are installed. The
//!   update public key is built into the binary (`HIVE_UPDATE_PUBKEY` at compile time) or
//!   set in `agent.toml`; the private key lives only in CI secrets.
//! - Non-owner devices install when idle; the owner's devices only show "new version".
//! - Swap: download → verify → keep the old binary as `.old` → replace → restart.
//!   The new process must mark itself healthy within 2 minutes (local self-check only —
//!   not dependent on the desk); after 3 failed starts it puts the old binary back.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use hive_proto::ids::Role;
use hive_proto::release::{Artifact, Package, ReleaseManifest, RolloutOrder, UpdateApplyParams};
use hive_proto::signed::Signed;
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::agent::{AGENT_VERSION, Agent};

/// Built-in update key (`ed25519:…`), set by CI when building releases.
pub const BUILTIN_UPDATE_KEY: Option<&str> = option_env!("HIVE_UPDATE_PUBKEY");

pub(crate) fn target_triple() -> &'static str {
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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Offer {
    pub manifest: Signed<ReleaseManifest>,
    #[serde(default)]
    pub order_id: Option<hive_proto::Nonce>,
}

const OFFER: &str = "update_offer";

fn saved(agent: &Agent) -> Option<(String, Offer)> {
    let text = agent.store.kv_get(OFFER).ok()??;
    let offer = serde_json::from_str(&text).ok().or_else(|| {
        // Older agents stored just the signed manifest.
        Some(Offer {
            manifest: serde_json::from_str(&text).ok()?,
            order_id: None,
        })
    })?;
    Some((text, offer))
}

pub(crate) fn available(agent: &Agent) -> Option<ReleaseManifest> {
    let (_, offer) = saved(agent)?;
    let m = offer.manifest.decode_unverified().ok()?;
    (newer(&m.version) && pick(&m).is_some()).then_some(m)
}

pub(crate) fn reconcile(agent: &Agent) {
    if let Some((text, offer)) = saved(agent)
        && let Ok(m) = offer.manifest.decode_unverified()
        && (!newer(&m.version)
            || (offer.order_id.is_some() && offer.order_id == agent.rollback_order))
    {
        let _ = agent.store.kv_remove_if(OFFER, &text);
    }
}

/// The desk says an update is available for us.
pub async fn offer(
    agent: &Arc<Agent>,
    manifest: Signed<ReleaseManifest>,
    order: Signed<RolloutOrder>,
) {
    let order_id = order.decode_unverified().ok().map(|o| o.id);
    let _ = accept(agent, Offer { manifest, order_id });
}

fn accept(agent: &Agent, offer: Offer) -> anyhow::Result<()> {
    if offer.order_id.is_some() && offer.order_id == agent.rollback_order {
        return Ok(());
    }
    let m = verify_manifest(&offer.manifest)?;
    if !newer(&m.version) || pick(&m).is_none() {
        return Ok(());
    }
    let text = serde_json::to_string(&offer)?;
    if agent.store.kv_get(OFFER)?.as_deref() == Some(&text) {
        return Ok(());
    }
    agent.store.kv_set(OFFER, &text)?;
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
    } else {
        agent.update_ready.notify_one();
    }
    Ok(())
}

/// A letter asked us to update (A → its devices, B → its C).
pub async fn apply_request(
    agent: &Arc<Agent>,
    _c: &crate::dispatch::Checked,
    p: UpdateApplyParams,
) -> Result<(serde_json::Value, Option<Vec<u8>>), hive_proto::envelope::ErrorBody> {
    use crate::dispatch::err;
    use hive_proto::envelope::ErrorCode;
    let m =
        verify_manifest(&p.manifest).map_err(|_| err(ErrorCode::Forbidden, "invalid manifest"))?;
    if !newer(&m.version) {
        return Ok((serde_json::json!({ "status": "already up to date" }), None));
    }
    accept(
        agent,
        Offer {
            manifest: p.manifest,
            order_id: None,
        },
    )
    .map_err(|_| err(ErrorCode::Unavailable, "offer not saved"))?;
    if agent.identity().and_then(|i| i.role()) == Some(Role::X) {
        return Ok((
            serde_json::json!({ "status": "offered to the owner" }),
            None,
        ));
    }
    Ok((serde_json::json!({ "status": "scheduled" }), None))
}

/// Idle = nothing transferring/running and CPU calm (plan §13.2), checked every minute.
pub(crate) async fn automatic(agent: Arc<Agent>) {
    loop {
        let busy = agent.busy.snapshot();
        let cpu = agent
            .last_metrics
            .lock()
            .ok()
            .and_then(|m| m.as_ref().map(|m| m.cpu_pct))
            .unwrap_or(0.0);
        if agent.confirmed.load(Ordering::Acquire)
            && agent.identity().is_some_and(|i| i.role() != Some(Role::X))
            && available(&agent).is_some()
            && busy.transfers == 0
            && busy.execs == 0
            && busy.shells == 0
            && cpu < 30.0
            && install_offered(&agent).await.is_err()
        {
            tracing::warn!("automatic update deferred");
        }
        tokio::select! {
            _ = agent.update_ready.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(60)) => {}
        }
    }
}

/// The owner clicked "update now" in the desktop app.
pub async fn install_offered(agent: &Arc<Agent>) -> anyhow::Result<()> {
    let _flight = agent
        .installing
        .try_lock()
        .map_err(|_| anyhow::anyhow!("update in progress"))?;
    let (text, offer) = saved(agent).ok_or_else(|| anyhow::anyhow!("no update available"))?;
    anyhow::ensure!(
        newer(&offer.manifest.decode_unverified()?.version),
        "not a newer release"
    );
    let m = verify_manifest(&offer.manifest)?;
    let art = pick(&m).ok_or_else(|| anyhow::anyhow!("no build for this machine"))?;
    let dir = agent.paths.updates();
    std::fs::create_dir_all(&dir)?;
    let download = dir.join(format!("hive-agent-{}.download", m.version));
    let bytes = reqwest::Client::new()
        .get(&art.url)
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("download failed"))?
        .error_for_status()
        .map_err(|_| anyhow::anyhow!("download refused"))?
        .bytes()
        .await
        .map_err(|_| anyhow::anyhow!("download interrupted"))?;
    anyhow::ensure!(bytes.len() as u64 == art.size, "size mismatch");
    anyhow::ensure!(
        hex::encode(Sha256::digest(&bytes)).eq_ignore_ascii_case(&art.sha256),
        "hash mismatch"
    );
    std::fs::write(&download, &bytes)?;
    let exe = std::env::current_exe()?;
    anyhow::ensure!(
        newer(&m.version) && agent.store.kv_get(OFFER)?.as_deref() == Some(&text),
        "offer changed"
    );
    crate::startup::activate(&exe, &download, &m.version, crate::now(), offer.order_id)?;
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
