//! Signed updates (plan §13, decision D-10).
//!
//! - Only artifacts listed in a manifest signed by the **update key** are installed. The
//!   update public key is built into the binary (`HIVE_UPDATE_PUBKEY` at compile time);
//!   the private key lives only in CI secrets.
//! - Non-owner devices install when idle; the owner's devices only show "new version".
//! - Swap: download → verify → keep the old binary as `.old` → replace → restart.
//!   The new process must mark itself healthy within 2 minutes (local self-check only —
//!   not dependent on the desk, except on a desk-only device, whose only line it is);
//!   after 3 failed starts it puts the old binary back.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use hive_proto::badge::BadgeChain;
use hive_proto::ids::{DeviceId, Role};
use hive_proto::release::{
    Artifact, CliArtifact, Package, ReleaseManifest, RolloutOrder, UpdateApplyParams,
};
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

fn pick_cli(m: &ReleaseManifest) -> Option<CliArtifact> {
    m.cli.iter().find(|a| a.target == target_triple()).cloned()
}

const CLI_BINARY: &str = if cfg!(windows) { "hive.exe" } else { "hive" };

fn find_cli_in(agent_exe: &Path, unix_fallback: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = agent_exe.parent() {
        let beside = dir.join(CLI_BINARY);
        if beside.is_file() {
            return Some(beside);
        }
    }
    if let Some(fallback) = unix_fallback
        && fallback.is_file()
    {
        return Some(fallback.to_path_buf());
    }
    None
}

fn needs_cli_sync(agent: &Agent, m: &ReleaseManifest) -> bool {
    // C devices download via their B; CLI auto-update for C is handled separately.
    agent.identity().and_then(|i| i.role()) != Some(Role::C)
        && m.version == AGENT_VERSION
        && pick_cli(m).is_some()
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
        && ((offer.order_id.is_some() && offer.order_id == agent.rollback_order)
            || (!newer(&m.version) && !needs_cli_sync(agent, &m)))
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
        if agent.confirmed.load(Ordering::Acquire) {
            sync_cli(&agent).await;
            if agent.identity().is_some_and(|i| i.role() != Some(Role::X))
                && available(&agent).is_some()
                && crate::idle::eligible(&agent)
                && agent.busy.reserve().is_some()
                && let Err(e) = install(&agent, true).await
            {
                // Our own fixed words, never an address or a token.
                tracing::warn!("automatic update deferred: {e}");
            }
        }
        tokio::select! {
            _ = agent.update_ready.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(60)) => {}
        }
    }
}

/// Replace an installed `hive` CLI after the new agent has confirmed itself healthy.
/// Runs for X devices too (the owner already approved this version); skips C devices
/// (they download via B, not directly).
async fn sync_cli(agent: &Agent) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let fallback = if cfg!(unix) {
        Some(Path::new("/usr/local/bin/hive"))
    } else {
        None
    };
    sync_cli_at(agent, &exe, fallback).await;
}

pub(crate) async fn sync_cli_at(agent: &Agent, agent_exe: &Path, unix_fallback: Option<&Path>) {
    if !agent.confirmed.load(Ordering::Acquire) {
        return;
    }
    if agent.identity().and_then(|i| i.role()) == Some(Role::C) {
        return;
    }
    let Ok(_flight) = agent.installing.try_lock() else {
        return;
    };
    let Some((text, offer)) = saved(agent) else {
        return;
    };
    if offer.order_id.is_some() && offer.order_id == agent.rollback_order {
        let _ = agent.store.kv_remove_if(OFFER, &text);
        return;
    }
    let Ok(unverified) = offer.manifest.decode_unverified() else {
        return;
    };
    if unverified.version != AGENT_VERSION {
        return;
    }
    let m = match verify_manifest(agent, &offer.manifest) {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!("cli update skipped: {e}");
            let _ = agent.store.kv_remove_if(OFFER, &text);
            return;
        }
    };
    let Some(art) = pick_cli(&m) else {
        let _ = agent.store.kv_remove_if(OFFER, &text);
        return;
    };
    let Some(cli_path) = find_cli_in(agent_exe, unix_fallback) else {
        let _ = agent.store.kv_remove_if(OFFER, &text);
        return;
    };
    if let Ok(existing) = std::fs::read(&cli_path)
        && hive_crypto::sha256_hex(&existing).eq_ignore_ascii_case(&art.sha256)
    {
        let _ = agent.store.kv_remove_if(OFFER, &text);
        return;
    }
    let bytes = match download_cli(&art).await {
        Ok(bytes) => bytes,
        Err(e) => {
            tracing::warn!("cli update deferred: {e}");
            return;
        }
    };
    if agent.store.kv_get(OFFER).ok().flatten().as_deref() != Some(&text) {
        return;
    }
    if let Err(e) = replace_cli(&cli_path, &bytes) {
        tracing::warn!("cli replace failed, will retry: {e}");
        return;
    }
    let _ = agent.store.kv_remove_if(OFFER, &text);
    agent.audit.record(
        hive_proto::audit::AuditKind::Update,
        None,
        None,
        format!("updated hive CLI to {}", m.version),
        serde_json::Value::Null,
    );
    tracing::info!(
        "updated hive CLI to {} at {}",
        m.version,
        cli_path.display()
    );
}

async fn download_cli(art: &CliArtifact) -> anyhow::Result<bytes::Bytes> {
    let response = fetch_url(&art.url).await?;
    verified_download(response, art.size, &art.sha256).await
}

fn replace_cli(cli_path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let dir = cli_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("cli path has no parent directory"))?;
    let name = cli_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("cli path has no file name"))?;
    let tmp = dir.join(format!(".{name}.new"));
    if let Err(e) = std::fs::write(&tmp, bytes) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
    }
    #[cfg(windows)]
    {
        let old = cli_path.with_extension("old");
        let _ = std::fs::remove_file(&old);
        if let Err(e) = std::fs::rename(cli_path, &old) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        if let Err(e) = std::fs::rename(&tmp, cli_path) {
            let _ = std::fs::rename(&old, cli_path);
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        let _ = std::fs::remove_file(&old);
    }
    #[cfg(not(windows))]
    {
        if let Err(e) = std::fs::rename(&tmp, cli_path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
    }
    Ok(())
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
    fetch_url(&art.url).await
}

async fn fetch_url(url: &str) -> anyhow::Result<reqwest::Response> {
    // Slow lines exist (25 KB/s between two clouds, seen 2026-12-16): as long as bytes keep
    // coming, half an hour is fine. A line that went dead is given up after a minute.
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .read_timeout(Duration::from_secs(60))
        .build()
        .map_err(|_| anyhow::anyhow!("download failed"))?
        .get(url)
        .timeout(Duration::from_secs(1800))
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("download failed"))
}

async fn verified_bytes(
    response: reqwest::Response,
    art: &Artifact,
) -> anyhow::Result<bytes::Bytes> {
    verified_download(response, art.size, &art.sha256).await
}

async fn verified_download(
    response: reqwest::Response,
    size: u64,
    sha256: &str,
) -> anyhow::Result<bytes::Bytes> {
    anyhow::ensure!(response.status().is_success(), "download refused");
    let bytes = response
        .bytes()
        .await
        .map_err(|_| anyhow::anyhow!("download interrupted"))?;
    anyhow::ensure!(bytes.len() as u64 == size, "size mismatch");
    anyhow::ensure!(
        hex::encode(Sha256::digest(&bytes)).eq_ignore_ascii_case(sha256),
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
    use std::sync::atomic::AtomicUsize;

    use axum::Router;
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::routing::get;
    use hive_crypto::DeviceKey;

    use super::*;
    use crate::config::AgentConfig;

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

    #[derive(Clone)]
    struct MockServerState {
        response: Arc<std::sync::Mutex<(StatusCode, Vec<u8>)>>,
        hits: Arc<AtomicUsize>,
    }

    async fn start_cli_server(
        initial_status: StatusCode,
        initial_body: Vec<u8>,
    ) -> (String, MockServerState) {
        let state = MockServerState {
            response: Arc::new(std::sync::Mutex::new((initial_status, initial_body))),
            hits: Arc::new(AtomicUsize::new(0)),
        };
        let app = Router::new()
            .route(
                "/hive-cli",
                get(|State(s): State<MockServerState>| async move {
                    s.hits.fetch_add(1, Ordering::SeqCst);
                    let (status, body) = s.response.lock().unwrap().clone();
                    (status, body)
                }),
            )
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}/hive-cli"), state)
    }

    fn test_agent(dir: &Path, update_key: &DeviceKey) -> Arc<Agent> {
        let mut agent = Agent::open(AgentConfig {
            state_dir: Some(dir.join("state")),
            depot_dir: Some(dir.join("depot")),
            ..Default::default()
        })
        .unwrap();
        Arc::get_mut(&mut agent).unwrap().update_key = Some(update_key.public());
        agent
    }

    fn test_manifest(version: &str, cli_url: &str, cli_bytes: &[u8]) -> ReleaseManifest {
        ReleaseManifest {
            v: 1,
            version: version.into(),
            published_at: 1_700_000_000,
            easytier_version: "2.6.4".into(),
            notes: "test".into(),
            artifacts: vec![Artifact {
                target: target_triple().into(),
                package: Package::Full,
                url: "https://invalid.invalid/hive-agent".into(),
                sha256: hive_crypto::sha256_hex(b"agent"),
                size: 5,
            }],
            cli: vec![CliArtifact {
                target: target_triple().into(),
                url: cli_url.into(),
                sha256: hive_crypto::sha256_hex(cli_bytes),
                size: cli_bytes.len() as u64,
            }],
        }
    }

    fn store_offer(agent: &Agent, key: &DeviceKey, manifest: &ReleaseManifest) {
        let offer = Offer {
            manifest: key.sign(manifest),
            order_id: None,
        };
        agent
            .store
            .kv_set(OFFER, &serde_json::to_string(&offer).unwrap())
            .unwrap();
    }

    #[tokio::test]
    async fn cli_updates_after_confirm_and_clears_notice() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let new_cli = b"new-hive-cli-binary-v2";
        let (url, server) = start_cli_server(StatusCode::OK, new_cli.to_vec()).await;
        let key = DeviceKey::generate();
        let agent = test_agent(dir.path(), &key);

        let bin_dir = dir.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let agent_exe = bin_dir.join(if cfg!(windows) {
            "hive-agent.exe"
        } else {
            "hive-agent"
        });
        let cli_path = bin_dir.join(CLI_BINARY);
        std::fs::write(&agent_exe, b"agent").unwrap();
        std::fs::write(&cli_path, b"old-hive-cli").unwrap();

        let manifest = test_manifest(AGENT_VERSION, &url, new_cli);
        store_offer(&agent, &key, &manifest);

        // reconcile must retain the current-version notice while CLI sync is pending.
        reconcile(&agent);
        assert!(agent.store.kv_get(OFFER).unwrap().is_some());

        // Before the new agent confirms healthy, CLI must not be touched.
        sync_cli_at(&agent, &agent_exe, None).await;
        assert_eq!(std::fs::read(&cli_path).unwrap(), b"old-hive-cli");
        assert!(agent.store.kv_get(OFFER).unwrap().is_some());
        assert_eq!(server.hits.load(Ordering::SeqCst), 0);

        // Once confirmed healthy, CLI is replaced and the notice is removed.
        agent.confirmed.store(true, Ordering::Release);
        sync_cli_at(&agent, &agent_exe, None).await;
        assert_eq!(std::fs::read(&cli_path).unwrap(), new_cli);
        assert!(agent.store.kv_get(OFFER).unwrap().is_none());
        assert_eq!(server.hits.load(Ordering::SeqCst), 1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&cli_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }

        // If the local CLI already matches the manifest's sha256, notice is removed without downloading.
        store_offer(&agent, &key, &manifest);
        sync_cli_at(&agent, &agent_exe, None).await;
        assert!(agent.store.kv_get(OFFER).unwrap().is_none());
        assert_eq!(server.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn cli_update_retries_after_download_or_hash_failure() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let new_cli = b"expected-cli-bytes";
        let (url, server) =
            start_cli_server(StatusCode::INTERNAL_SERVER_ERROR, b"error".to_vec()).await;
        let key = DeviceKey::generate();
        let agent = test_agent(dir.path(), &key);
        agent.confirmed.store(true, Ordering::Release);

        let bin_dir = dir.path().join("bin");
        let fallback_dir = dir.path().join("usr-local-bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&fallback_dir).unwrap();
        let agent_exe = bin_dir.join("hive-agent");
        let fallback_cli = fallback_dir.join("hive");
        std::fs::write(&agent_exe, b"agent").unwrap();
        std::fs::write(&fallback_cli, b"old-cli").unwrap();

        store_offer(&agent, &key, &test_manifest(AGENT_VERSION, &url, new_cli));

        // 1) HTTP 500: CLI unchanged, notice retained.
        sync_cli_at(&agent, &agent_exe, Some(&fallback_cli)).await;
        assert_eq!(std::fs::read(&fallback_cli).unwrap(), b"old-cli");
        assert!(agent.store.kv_get(OFFER).unwrap().is_some());

        // 2) Same size, wrong sha256: CLI unchanged, notice retained.
        *server.response.lock().unwrap() = (StatusCode::OK, b"tampered-cli-bytes".to_vec());
        sync_cli_at(&agent, &agent_exe, Some(&fallback_cli)).await;
        assert_eq!(std::fs::read(&fallback_cli).unwrap(), b"old-cli");
        assert!(agent.store.kv_get(OFFER).unwrap().is_some());

        // 3) Wrong size: CLI unchanged, notice retained.
        *server.response.lock().unwrap() = (StatusCode::OK, b"short".to_vec());
        sync_cli_at(&agent, &agent_exe, Some(&fallback_cli)).await;
        assert_eq!(std::fs::read(&fallback_cli).unwrap(), b"old-cli");
        assert!(agent.store.kv_get(OFFER).unwrap().is_some());

        // 4) Server recovers: retry succeeds, CLI replaced, notice removed.
        *server.response.lock().unwrap() = (StatusCode::OK, new_cli.to_vec());
        sync_cli_at(&agent, &agent_exe, Some(&fallback_cli)).await;
        assert_eq!(std::fs::read(&fallback_cli).unwrap(), new_cli);
        assert!(agent.store.kv_get(OFFER).unwrap().is_none());
        assert!(!fallback_dir.join(".hive.new").exists());
        assert!(!fallback_cli.with_extension("old").exists());
    }

    #[tokio::test]
    async fn cli_update_applies_to_x_and_skips_c() {
        use hive_crypto::issue::{IssuerKey, issue_badge};
        use hive_proto::badge::{BadgeBody, HolderKind, Issuer};

        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let new_cli = b"new-cli-for-x";
        let (url, server) = start_cli_server(StatusCode::OK, new_cli.to_vec()).await;
        let key = DeviceKey::generate();
        let root = hive_crypto::RootKey::from_seed_for_tests(hive_crypto::random_bytes());

        let enroll = |sub: &str, role: Role| {
            let agent = test_agent(&dir.path().join(sub), &key);
            let mut id =
                crate::identity::Identity::create(&agent.paths, sub.parse().unwrap(), sub.into())
                    .unwrap();
            id.root = Some(root.public());
            let badge = BadgeBody {
                v: 1,
                device_id: id.device_id.clone(),
                name: sub.into(),
                role,
                manager: (role == Role::C).then(|| "mgr".parse().unwrap()),
                holder: HolderKind::Agent,
                pubkey: id.key.public(),
                enc_pubkey: Some(id.enc.public()),
                issuer: Issuer::Root,
                issued_at: crate::now() - 60,
                valid_until: crate::now() + 86_400,
                serial: hive_crypto::new_serial(),
            };
            let chain = issue_badge(IssuerKey::Root(&root), badge).unwrap();
            id.install_chain(chain, &Default::default(), crate::now())
                .unwrap();
            agent.set_identity(id);
            agent.confirmed.store(true, Ordering::Release);
            agent
        };

        let bin_dir = dir.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let agent_exe = bin_dir.join(if cfg!(windows) {
            "hive-agent.exe"
        } else {
            "hive-agent"
        });
        let cli_path = bin_dir.join(CLI_BINARY);
        std::fs::write(&agent_exe, b"agent").unwrap();
        std::fs::write(&cli_path, b"old-cli").unwrap();

        let manifest = test_manifest(AGENT_VERSION, &url, new_cli);

        // C devices skip direct CLI download and reconcile clears their notice.
        let c = enroll("devc", Role::C);
        store_offer(&c, &key, &manifest);
        sync_cli_at(&c, &agent_exe, None).await;
        assert_eq!(std::fs::read(&cli_path).unwrap(), b"old-cli");
        assert_eq!(server.hits.load(Ordering::SeqCst), 0);
        reconcile(&c);
        assert!(c.store.kv_get(OFFER).unwrap().is_none());

        // X devices update their CLI once confirmed without asking again.
        let x = enroll("devx", Role::X);
        store_offer(&x, &key, &manifest);
        reconcile(&x);
        assert!(x.store.kv_get(OFFER).unwrap().is_some());
        sync_cli_at(&x, &agent_exe, None).await;
        assert_eq!(std::fs::read(&cli_path).unwrap(), new_cli);
        assert!(x.store.kv_get(OFFER).unwrap().is_none());
        assert_eq!(server.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn cli_update_skips_other_versions_missing_cli_and_bad_signatures() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let new_cli = b"new-cli";
        let (url, server) = start_cli_server(StatusCode::OK, new_cli.to_vec()).await;
        let key = DeviceKey::generate();
        let agent = test_agent(dir.path(), &key);
        agent.confirmed.store(true, Ordering::Release);

        let bin_dir = dir.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let agent_exe = bin_dir.join(if cfg!(windows) {
            "hive-agent.exe"
        } else {
            "hive-agent"
        });
        let cli_path = bin_dir.join(CLI_BINARY);
        std::fs::write(&agent_exe, b"agent").unwrap();
        std::fs::write(&cli_path, b"old-cli").unwrap();

        // Notice for a newer version: CLI untouched, notice kept for agent update.
        store_offer(&agent, &key, &test_manifest("9.0.0", &url, new_cli));
        sync_cli_at(&agent, &agent_exe, None).await;
        assert_eq!(std::fs::read(&cli_path).unwrap(), b"old-cli");
        assert!(agent.store.kv_get(OFFER).unwrap().is_some());
        assert_eq!(server.hits.load(Ordering::SeqCst), 0);

        // Notice for an older version: CLI untouched; reconcile removes the stale notice.
        store_offer(&agent, &key, &test_manifest("0.0.1", &url, new_cli));
        sync_cli_at(&agent, &agent_exe, None).await;
        assert_eq!(std::fs::read(&cli_path).unwrap(), b"old-cli");
        assert_eq!(server.hits.load(Ordering::SeqCst), 0);
        reconcile(&agent);
        assert!(agent.store.kv_get(OFFER).unwrap().is_none());

        // Bad signature on current version: CLI untouched, notice cleared.
        let wrong_key = DeviceKey::generate();
        store_offer(
            &agent,
            &wrong_key,
            &test_manifest(AGENT_VERSION, &url, new_cli),
        );
        sync_cli_at(&agent, &agent_exe, None).await;
        assert_eq!(std::fs::read(&cli_path).unwrap(), b"old-cli");
        assert!(agent.store.kv_get(OFFER).unwrap().is_none());
        assert_eq!(server.hits.load(Ordering::SeqCst), 0);

        // CLI not installed on this machine: do not create anything, remove notice.
        std::fs::remove_file(&cli_path).unwrap();
        store_offer(&agent, &key, &test_manifest(AGENT_VERSION, &url, new_cli));
        sync_cli_at(&agent, &agent_exe, None).await;
        assert!(!cli_path.exists());
        assert!(agent.store.kv_get(OFFER).unwrap().is_none());
        assert_eq!(server.hits.load(Ordering::SeqCst), 0);
    }
}
