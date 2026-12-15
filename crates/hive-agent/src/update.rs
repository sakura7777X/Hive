//! Signed updates (plan §13, decision D-10).
//!
//! - Only artifacts listed in a manifest signed by the **update key** are installed. The
//!   update public key is built into the binary (`HIVE_UPDATE_PUBKEY` at compile time);
//!   the private key lives only in CI secrets.
//! - Non-owner devices install when idle; the owner's devices only show "new version".
//! - Swap: download → verify → keep the old binary as `.old` → replace → restart.
//!   The new process must mark itself healthy within 2 minutes (local self-check only —
//!   not dependent on the desk); after 3 failed starts it puts the old binary back.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use hive_proto::badge::BadgeChain;
use hive_proto::ids::{DeviceId, Role};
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

fn my_package(agent: &Agent) -> Package {
    if cfg!(feature = "manage") && agent.identity().and_then(|i| i.role()) != Some(Role::C) {
        Package::Full
    } else {
        Package::Compact
    }
}

/// Verify a manifest with the update key.
fn verify_manifest(agent: &Agent, m: &Signed<ReleaseManifest>) -> anyhow::Result<ReleaseManifest> {
    let key = agent
        .update_key
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("this build has no update key; updates are disabled"))?;
    Ok(hive_crypto::verify_by(m, key)?)
}

fn pick(agent: &Agent, m: &ReleaseManifest) -> Option<Artifact> {
    let package = my_package(agent);
    m.artifacts
        .iter()
        .find(|a| a.target == target_triple() && a.package == package)
        .cloned()
}

fn newer(candidate: &str) -> bool {
    newer_than(candidate, AGENT_VERSION)
}

pub(crate) fn newer_than(candidate: &str, current: &str) -> bool {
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
    (newer(&m.version) && pick(agent, &m).is_some()).then_some(m)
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

/// Resolve delivery before selecting a local package: B's build and version are
/// irrelevant to an offer for one of its clients.
pub fn offer(
    agent: &Agent,
    manifest: Signed<ReleaseManifest>,
    order: Signed<RolloutOrder>,
    stage: Option<usize>,
    targets: Vec<DeviceId>,
    issuer_chain: Option<BadgeChain>,
) -> anyhow::Result<()> {
    let (id, me) = agent.me()?;
    let m = verify_manifest(agent, &manifest)?;
    let o = if let Some(chain) = issuer_chain {
        let root = id.root.as_ref().ok_or_else(|| anyhow::anyhow!("no root"))?;
        let set = agent
            .revocations
            .read()
            .map_err(|_| anyhow::anyhow!("no revocation set"))?;
        let issuer = hive_crypto::verify_chain(&chain, root, crate::now(), &set)?;
        let o = hive_crypto::verify_by(&order, issuer.pubkey())?;
        anyhow::ensure!(issuer.role() == Role::A && &o.issuer == issuer.device_id());
        o
    } else {
        let peer = agent
            .directory
            .get(&order.decode_unverified()?.issuer)
            .ok_or_else(|| anyhow::anyhow!("unknown issuer"))?;
        anyhow::ensure!(!peer.revoked && peer.role == Role::A);
        hive_crypto::verify_by(&order, &peer.pubkey)?
    };
    anyhow::ensure!(
        o.version == m.version
            && o.manifest_sha256 == hive_crypto::sha256_hex(&manifest.payload_bytes()?)
    );
    let offer = Offer {
        manifest,
        order_id: Some(o.id),
    };
    let Some(stage) = stage else {
        // A legacy frame has no routing information. Never guess on a mixed B/C plan.
        anyhow::ensure!(
            targets.is_empty()
                && (me.role != Role::B
                    || !o
                        .stages
                        .iter()
                        .flat_map(|s| &s.devices)
                        .any(|c| crate::lines_known(agent, c)))
        );
        return accept(agent, offer);
    };
    let stage = o
        .stages
        .get(stage)
        .ok_or_else(|| anyhow::anyhow!("invalid stage"))?;
    for target in targets {
        let local = target == me.device_id;
        anyhow::ensure!(stage.devices.contains(&target) || (stage.percent > 0 && local));
        if local {
            accept(agent, offer.clone())?;
        } else {
            anyhow::ensure!(me.role == Role::B && crate::lines_known(agent, &target));
            agent.store.kv_set(
                &format!("line_update:{target}"),
                &serde_json::to_string(&offer)?,
            )?;
        }
    }
    Ok(())
}

#[cfg(feature = "manage")]
pub(crate) fn line_offer(agent: &Agent, hb: &hive_proto::heartbeat::Heartbeat) -> Option<Offer> {
    let key = format!("line_update:{}", hb.device_id);
    let text = agent.store.kv_get(&key).ok()??;
    let offer: Offer = serde_json::from_str(&text).ok()?;
    let m = verify_manifest(agent, &offer.manifest).ok()?;
    if (hb.update_confirmed && hb.agent_version == m.version)
        || (hb.rollback_order.is_some() && hb.rollback_order == offer.order_id)
    {
        let _ = agent.store.kv_remove_if(&key, &text);
        return None;
    }
    Some(offer)
}

pub(crate) fn accept(agent: &Agent, offer: Offer) -> anyhow::Result<()> {
    if offer.order_id.is_some() && offer.order_id == agent.rollback_order {
        return Ok(());
    }
    let m = verify_manifest(agent, &offer.manifest)?;
    if !newer(&m.version) || pick(agent, &m).is_none() {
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
    let m = verify_manifest(agent, &p.manifest)
        .map_err(|_| err(ErrorCode::Forbidden, "invalid manifest"))?;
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
        if agent.confirmed.load(Ordering::Acquire)
            && agent.identity().is_some_and(|i| i.role() != Some(Role::X))
            && available(&agent).is_some()
            && crate::idle::eligible(&agent)
            && agent.busy.reserve().is_some()
            && install(&agent, true).await.is_err()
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
    install(agent, false).await
}

async fn install(agent: &Arc<Agent>, automatic: bool) -> anyhow::Result<()> {
    let _flight = agent
        .installing
        .try_lock()
        .map_err(|_| anyhow::anyhow!("update in progress"))?;
    let (text, offer) = saved(agent).ok_or_else(|| anyhow::anyhow!("no update available"))?;
    anyhow::ensure!(
        newer(&offer.manifest.decode_unverified()?.version),
        "not a newer release"
    );
    let m = verify_manifest(agent, &offer.manifest)?;
    let art = pick(agent, &m).ok_or_else(|| anyhow::anyhow!("no build for this machine"))?;
    let dir = agent.paths.updates();
    std::fs::create_dir_all(&dir)?;
    let download = dir.join(format!("hive-agent-{}.download", m.version));
    let (id, me) = agent.me()?;
    let response = if me.role == Role::C {
        let link = id
            .manager_link
            .ok_or_else(|| anyhow::anyhow!("no manager"))?;
        let pc = agent
            .peers()
            .ok_or_else(|| anyhow::anyhow!("no private line"))?;
        let request = LineDownload {
            chain: id.chain.ok_or_else(|| anyhow::anyhow!("no chain"))?,
            sha256: art.sha256.clone(),
        };
        pc.line_download(link.b_ip.parse()?, link.b_port, &request)
            .await?
    } else {
        fetch(&art).await?
    };
    let bytes = verified_bytes(response, &art).await?;
    std::fs::write(&download, &bytes)?;
    let exe = std::env::current_exe()?;
    let _reservation = agent
        .busy
        .reserve()
        .ok_or_else(|| anyhow::anyhow!("device busy"))?;
    anyhow::ensure!(!automatic || crate::idle::eligible(agent), "no longer idle");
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

#[derive(Serialize, Deserialize)]
pub(crate) struct LineDownload {
    pub chain: BadgeChain,
    pub sha256: String,
}

async fn fetch(art: &Artifact) -> anyhow::Result<reqwest::Response> {
    reqwest::Client::new()
        .get(&art.url)
        .timeout(Duration::from_secs(300))
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("download failed"))
}

async fn verified_bytes(
    response: reqwest::Response,
    art: &Artifact,
) -> anyhow::Result<bytes::Bytes> {
    anyhow::ensure!(response.status().is_success(), "download refused");
    let bytes = response
        .bytes()
        .await
        .map_err(|_| anyhow::anyhow!("download interrupted"))?;
    anyhow::ensure!(bytes.len() as u64 == art.size, "size mismatch");
    anyhow::ensure!(
        hex::encode(Sha256::digest(&bytes)).eq_ignore_ascii_case(&art.sha256),
        "hash mismatch"
    );
    Ok(bytes)
}

#[cfg(feature = "manage")]
pub(crate) async fn for_client(
    agent: &Agent,
    c: &DeviceId,
    hash: &str,
) -> anyhow::Result<bytes::Bytes> {
    let text = agent
        .store
        .kv_get(&format!("line_update:{c}"))?
        .ok_or_else(|| anyhow::anyhow!("no offer"))?;
    let offer: Offer = serde_json::from_str(&text)?;
    let m = verify_manifest(agent, &offer.manifest)?;
    let art = m
        .artifacts
        .iter()
        .find(|a| a.package == Package::Compact && a.sha256 == hash)
        .ok_or_else(|| anyhow::anyhow!("not offered"))?;
    verified_bytes(fetch(art).await?, art).await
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
