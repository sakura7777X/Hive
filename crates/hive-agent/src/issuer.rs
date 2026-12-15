//! Chief-agent (A) duties: invites, signing badges for new devices and browsers, renewing
//! badges, revoking. Runs automatically on A's machine — no AI session has to be awake.

use std::sync::Arc;

use hive_crypto::issue::{IssuerKey, issue_badge, renew_badge};
use hive_crypto::verify_by;
use hive_proto::audit::AuditKind;
use hive_proto::badge::{BadgeBody, BadgeChain, HolderKind, Issuer, default_validity_secs};
use hive_proto::device::DeviceView;
use hive_proto::envelope::{
    Action, ErrorCode, InviteRegisterParams, RolloutStartParams, WebInviteParams, WebInviteResult,
};
use hive_proto::ids::Platform;
use hive_proto::ids::{DeviceId, Nonce, Role};
use hive_proto::invite::{
    INVITE_CODE_PREFIX, Invite, InviteCode, PendingEnrollment, PendingWebEnrollment, WebInvite,
};
use hive_proto::release::{Package, ReleaseManifest, RolloutOrder, RolloutStage};
use hive_proto::revocation::{Revocation, RevocationNotice};
use hive_proto::signed::{Signed, encode_code};
use hive_proto::ws::DeviceFrame;
use rusqlite::{OptionalExtension, params};
use tokio::sync::mpsc;

use crate::agent::Agent;

fn require_role(
    agent: &Agent,
    roles: &[Role],
) -> anyhow::Result<(crate::identity::Identity, BadgeBody)> {
    let (id, me) = agent.me()?;
    if !roles.contains(&me.role) {
        return Err(crate::dispatch::err(
            ErrorCode::Forbidden,
            "this device is not allowed to do that",
        )
        .into());
    }
    Ok((id, me))
}

struct StoredInvite {
    device_id: DeviceId,
    role: Role,
    name: String,
    secret: String,
    expires_at: i64,
    used: bool,
}

fn load_invite(agent: &Agent, id: &Nonce, kind: &str) -> Option<StoredInvite> {
    agent
        .store
        .with(|c| {
            c.query_row(
                "SELECT device_id, role, name, secret, expires_at, used FROM invites WHERE id = ?1 AND kind = ?2",
                params![id.as_str(), kind],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                    ))
                },
            )
            .optional()
        })
        .ok()
        .flatten()
        .and_then(|(d, role, name, secret, exp, used)| {
            Some(StoredInvite {
                device_id: DeviceId::parse(&d).ok()?,
                role: role.parse().ok()?,
                name,
                secret,
                expires_at: exp,
                used: used != 0,
            })
        })
}

#[allow(clippy::too_many_arguments)]
pub fn store_invite(
    agent: &Agent,
    id: &Nonce,
    kind: &str,
    device: &DeviceId,
    role: Role,
    name: &str,
    secret: &str,
    expires: i64,
) -> anyhow::Result<()> {
    agent.store.with(|c| {
        c.execute(
            "INSERT INTO invites (id, kind, device_id, role, name, secret, created_at, expires_at, used) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)",
            params![id.as_str(), kind, device.as_str(), role.as_str(), name, secret, crate::now(), expires],
        )
        .map(|_| ())
    })
}

pub fn mark_used(agent: &Agent, id: &Nonce) {
    let _ = agent.store.with(|c| {
        c.execute(
            "UPDATE invites SET used = 1, secret = '' WHERE id = ?1",
            params![id.as_str()],
        )
        .map(|_| ())
    });
}

/// `hive invite --role B --name B5` → a one-time code for the new device.
pub async fn create_invite(
    agent: &Arc<Agent>,
    role: Role,
    name: &str,
    ttl_secs: i64,
) -> anyhow::Result<String> {
    let (id, me) = require_role(agent, &[Role::A])?;
    anyhow::ensure!(
        matches!(role, Role::X | Role::B | Role::D | Role::S),
        "invites are for X, B, D or S devices"
    );
    let now = crate::now();
    let invite = Invite {
        v: hive_proto::PROTO_VERSION,
        id: hive_crypto::new_nonce(),
        device_id: hive_crypto::rand::device_id_from_hint(name),
        name: name.to_string(),
        role,
        issuer: me.device_id.clone(),
        issued_at: now,
        expires_at: now + ttl_secs.clamp(600, 30 * 86_400),
    };
    let signed = id.key.sign(&invite);
    let secret = hive_crypto::rand::random_secret_b64();
    store_invite(
        agent,
        &invite.id,
        "device",
        &invite.device_id,
        role,
        name,
        &secret,
        invite.expires_at,
    )?;
    let d = crate::outgoing::to_desk(
        agent,
        Action::InviteRegister,
        &InviteRegisterParams {
            invite: signed.clone(),
        },
    )
    .await?;
    anyhow::ensure!(
        d.ok,
        "front desk refused the invite: {}",
        d.error.map(|e| e.message).unwrap_or_default()
    );
    let code = InviteCode {
        v: hive_proto::PROTO_VERSION,
        server: id.server.clone().unwrap_or_default(),
        root: id
            .root
            .clone()
            .ok_or_else(|| anyhow::anyhow!("no trust anchor"))?,
        invite: signed,
        issuer_chain: id.chain.clone().unwrap_or_default(),
        secret,
    };
    agent.audit.record(
        AuditKind::Enroll,
        Some(&me.device_id),
        Some(&invite.device_id),
        format!("invited {} as {}", name, role),
        serde_json::Value::Null,
    );
    Ok(encode_code(INVITE_CODE_PREFIX, &code))
}

/// A browser invitation as `hive web invite` shows it once.
pub struct WebInviteCreated {
    /// The 64-character key the new browser signs in with.
    pub key: String,
    /// Where it signs in (`None` from a desk that does not say).
    pub entry_url: Option<String>,
}

/// `hive web invite` → the key (shown once) and the web entry for a new browser.
pub async fn create_web_invite(
    agent: &Arc<Agent>,
    name: &str,
    ttl_secs: i64,
) -> anyhow::Result<WebInviteCreated> {
    let (id, me) = require_role(agent, &[Role::A])?;
    let now = crate::now();
    let key64 = hive_crypto::proofs::new_web_key64();
    let token = hive_crypto::proofs::web_login_token(&key64);
    let invite = WebInvite {
        v: hive_proto::PROTO_VERSION,
        // Derived from the key so the browser can compute it for its proof.
        id: hive_crypto::proofs::web_invite_id(&key64),
        device_id: hive_crypto::rand::device_id_from_hint(&format!("web {name}")),
        name: name.to_string(),
        login_hash: hive_crypto::proofs::web_login_hash(&token),
        issuer: me.device_id.clone(),
        issued_at: now,
        expires_at: now + ttl_secs.clamp(600, 7 * 86_400),
    };
    let signed = id.key.sign(&invite);
    store_invite(
        agent,
        &invite.id,
        "web",
        &invite.device_id,
        Role::X,
        name,
        &key64,
        invite.expires_at,
    )?;
    let d = crate::outgoing::to_desk(
        agent,
        Action::WebInvite,
        &WebInviteParams { invite: signed },
    )
    .await?;
    anyhow::ensure!(
        d.ok,
        "front desk refused the web invite: {}",
        d.error.map(|e| e.message).unwrap_or_default()
    );
    let entry_url = serde_json::from_value::<WebInviteResult>(d.result)
        .ok()
        .map(|r| r.entry_url);
    Ok(WebInviteCreated {
        key: key64.to_string(),
        entry_url,
    })
}

/// Sign badges for enrollments whose proofs check out (automatic, no human needed).
pub async fn handle_pending(
    agent: &Arc<Agent>,
    tx: &mpsc::Sender<DeviceFrame>,
    devices: Vec<PendingEnrollment>,
    browsers: Vec<PendingWebEnrollment>,
) {
    let Ok((id, me)) = require_role(agent, &[Role::A]) else {
        return;
    };
    let Some(chain) = id.chain.clone() else {
        return;
    };
    let now = crate::now();
    for p in devices {
        let Ok(invite) = verify_by(&p.invite, &me.pubkey) else {
            continue;
        }; // another A's invite
        let Some(stored) = load_invite(agent, &invite.id, "device") else {
            continue;
        };
        let ok = !stored.used
            && stored.expires_at >= now
            && stored.device_id == p.request.device_id
            && stored.role == invite.role
            && hive_crypto::proofs::check_enroll_proof(
                &stored.secret,
                &invite.id,
                &p.request.pubkey,
                &p.request.enc_pubkey,
                &p.request.proof,
            );
        if !ok {
            let _ = tx
                .send(DeviceFrame::RejectEnrollment {
                    invite_id: invite.id.clone(),
                    reason: "proof does not match the invite".into(),
                })
                .await;
            agent.notify(
                hive_proto::ws::NotifyLevel::Warning,
                "enroll_rejected",
                "拒绝了一次入伙",
                format!("{} 的证明对不上", p.request.device_id),
            );
            continue;
        }
        let body = BadgeBody {
            v: hive_proto::PROTO_VERSION,
            device_id: stored.device_id.clone(),
            name: stored.name.clone(),
            role: stored.role,
            manager: None,
            holder: HolderKind::Agent,
            pubkey: p.request.pubkey.clone(),
            enc_pubkey: Some(p.request.enc_pubkey),
            issuer: Issuer::Device(me.device_id.clone()),
            issued_at: now,
            valid_until: now + default_validity_secs(stored.role),
            serial: hive_crypto::new_serial(),
        };
        match issue_badge(
            IssuerKey::Device {
                key: &id.key,
                chain: &chain,
            },
            body,
        ) {
            Ok(new_chain) => {
                mark_used(agent, &invite.id);
                let _ = tx
                    .send(DeviceFrame::IssueBadge {
                        invite_id: invite.id.clone(),
                        chain: new_chain,
                    })
                    .await;
                agent.audit.record(
                    AuditKind::BadgeIssue,
                    Some(&me.device_id),
                    Some(&stored.device_id),
                    format!("signed badge for {}", stored.name),
                    serde_json::json!({"role": stored.role}),
                );
            }
            Err(e) => tracing::error!("badge issuing failed: {e}"),
        }
    }
    for b in browsers {
        let Some(stored) = load_invite(agent, &b.invite_id, "web") else {
            continue;
        };
        let ok = !stored.used
            && stored.expires_at >= now
            && stored.device_id == b.device_id
            && hive_crypto::proofs::check_web_proof(
                &stored.secret,
                &b.invite_id,
                &b.pubkey,
                &b.proof,
            );
        if !ok {
            let _ = tx
                .send(DeviceFrame::RejectEnrollment {
                    invite_id: b.invite_id.clone(),
                    reason: "browser proof does not match".into(),
                })
                .await;
            continue;
        }
        let body = BadgeBody {
            v: hive_proto::PROTO_VERSION,
            device_id: stored.device_id.clone(),
            name: stored.name.clone(),
            role: Role::X,
            manager: None,
            holder: HolderKind::Browser,
            pubkey: b.pubkey.clone(),
            enc_pubkey: None,
            issuer: Issuer::Device(me.device_id.clone()),
            issued_at: now,
            valid_until: now + default_validity_secs(Role::X),
            serial: hive_crypto::new_serial(),
        };
        if let Ok(new_chain) = issue_badge(
            IssuerKey::Device {
                key: &id.key,
                chain: &chain,
            },
            body,
        ) {
            mark_used(agent, &b.invite_id);
            let _ = tx
                .send(DeviceFrame::IssueWebBadge {
                    invite_id: b.invite_id.clone(),
                    chain: new_chain,
                })
                .await;
            agent.audit.record(
                AuditKind::BadgeIssue,
                Some(&me.device_id),
                Some(&stored.device_id),
                format!("signed browser badge for {}", stored.name),
                serde_json::Value::Null,
            );
        }
    }
}

/// Re-sign badges that are close to expiry (only roles an A may issue, only unrevoked).
pub async fn handle_renewals(
    agent: &Arc<Agent>,
    tx: &mpsc::Sender<DeviceFrame>,
    chains: Vec<BadgeChain>,
) {
    let Ok((id, me)) = require_role(agent, &[Role::A]) else {
        return;
    };
    let (Some(chain), Some(root)) = (id.chain.clone(), id.root.clone()) else {
        return;
    };
    let now = crate::now();
    let set = agent
        .revocations
        .read()
        .map(|s| s.clone())
        .unwrap_or_default();
    for c in chains {
        let Ok(v) = hive_crypto::verify_chain(&c, &root, now, &set) else {
            continue;
        };
        if !matches!(v.role(), Role::X | Role::B | Role::D | Role::S) {
            continue;
        }
        if let Ok(new_chain) = renew_badge(
            IssuerKey::Device {
                key: &id.key,
                chain: &chain,
            },
            &v.leaf,
            now,
        ) {
            let _ = tx.send(DeviceFrame::RenewBadge { chain: new_chain }).await;
            agent.audit.record(
                AuditKind::BadgeIssue,
                Some(&me.device_id),
                Some(v.device_id()),
                "renewed badge",
                serde_json::Value::Null,
            );
        }
    }
}

/// Revoke a device (A: anyone but an A; B: only its own C). Applied locally and sent to the desk.
pub async fn revoke(agent: &Arc<Agent>, target: &DeviceId, reason: &str) -> anyhow::Result<()> {
    let (id, me) = require_role(agent, &[Role::A, Role::B])?;
    let entry = match agent.directory.get(target) {
        Some(e) => (e.role, e.manager, e.pubkey),
        // A's peer directory holds the main network only; a C is looked up at the desk,
        // which knows its badge from its B's line report (found on the real network:
        // `hive revoke <C>` on A failed with "unknown device").
        None if me.role == Role::A => desk_device(agent, target).await?,
        None => {
            return Err(crate::dispatch::err(ErrorCode::NotFound, "unknown device").into());
        }
    };
    let (role, manager, pubkey) = entry;
    match me.role {
        Role::A => anyhow::ensure!(
            role != Role::A,
            "only the owner's root key can remove a chief agent"
        ),
        Role::B => anyhow::ensure!(
            role == Role::C && manager.as_ref() == Some(&me.device_id),
            "you can only remove your own clients"
        ),
        _ => unreachable!(),
    }
    let rev = Revocation {
        v: hive_proto::PROTO_VERSION,
        id: hive_crypto::new_nonce(),
        target_device: target.clone(),
        target_pubkey: pubkey,
        target_role: role,
        target_manager: manager,
        reason: reason.to_string(),
        issuer: Issuer::Device(me.device_id.clone()),
        issued_at: crate::now(),
    };
    let notice = RevocationNotice {
        revocation: id.key.sign(&rev),
        issuer_chain: id.chain.clone().unwrap_or_default(),
    };
    if let (Some(root), Ok(mut set)) = (id.root.clone(), agent.revocations.write()) {
        set.add_notice(&notice, &root, crate::now())?;
    }
    agent.save_revocations();
    agent.desk.send(DeviceFrame::PublishRevocation { notice });
    agent.audit.record(
        AuditKind::Revoke,
        Some(&me.device_id),
        Some(target),
        format!("revoked {target}: {reason}"),
        serde_json::Value::Null,
    );
    Ok(())
}

/// A device as the desk knows it: role, manager and badge key. Only a device that is not
/// revoked and whose key the desk reports. A desk that lied about the key would only make
/// the revocation miss (it names the device id and key together), never hit another device.
async fn desk_device(
    agent: &Agent,
    target: &DeviceId,
) -> anyhow::Result<(Role, Option<DeviceId>, hive_proto::PublicKey)> {
    let unknown = || crate::dispatch::err(ErrorCode::NotFound, "unknown device");
    let (status, body) = agent
        .desk
        .ui_query(&format!("/ui/v1/devices/{target}"))
        .await
        .map_err(|_| {
            crate::dispatch::err(ErrorCode::Unavailable, "could not reach the front desk")
        })?;
    if status == 404 {
        return Err(unknown().into());
    }
    let detail: hive_proto::ui::DeviceDetail = (status == 200)
        .then(|| serde_json::from_value(body).ok())
        .flatten()
        .ok_or_else(|| {
            crate::dispatch::err(
                ErrorCode::Unavailable,
                "could not read the device from the front desk",
            )
        })?;
    let d = detail.device;
    if &d.device_id != target || d.status == hive_proto::device::DeviceStatus::Revoked {
        return Err(unknown().into());
    }
    let pubkey = d.pubkey.ok_or_else(unknown)?;
    Ok((d.role, d.manager, pubkey))
}

/// Result of `POST /cli/v1/rollout`.
#[derive(Debug, serde::Serialize)]
pub struct RolloutStarted {
    pub order_id: Nonce,
    pub version: String,
    /// Private-line devices (C) named in the last batch; their B hands the update over.
    pub lines: Vec<DeviceId>,
    /// Private-line devices left out because the manifest has no compact package.
    pub lines_without_package: Vec<DeviceId>,
    /// What A could not check before signing (e.g. a canary's platform is unknown).
    pub warnings: Vec<String>,
    pub result: serde_json::Value,
}

/// Plan §13.1: the canary first, then 25 % of the remaining main-network devices, then
/// all of them. Each batch waits until the previous one has stayed healthy for `wait_secs`.
pub const ROLLOUT_BATCHES: [u8; 2] = [25, 100];

/// Who a rollout reaches besides the main network, and what A could not verify.
#[derive(Debug, Default, PartialEq)]
pub struct RolloutTargets {
    pub lines: Vec<DeviceId>,
    pub lines_without_package: Vec<DeviceId>,
    pub warnings: Vec<String>,
}

fn invalid(message: impl Into<String>) -> anyhow::Error {
    crate::dispatch::err(ErrorCode::Invalid, message.into()).into()
}

/// The manifest A is asked to roll out, verified when this build knows the update key
/// (the desk always verifies), with a usable version and at least one full agent package.
pub fn open_manifest(
    agent: &Agent,
    manifest: &Signed<ReleaseManifest>,
) -> anyhow::Result<ReleaseManifest> {
    let decoded = match agent.update_key.as_ref() {
        Some(key) => verify_by(manifest, key)
            .map_err(|_| invalid("manifest signature does not match the update key"))?,
        None => manifest
            .decode_unverified()
            .map_err(|_| invalid("invalid release manifest"))?,
    };
    if decoded.v != hive_proto::PROTO_VERSION {
        return Err(invalid("invalid release manifest"));
    }
    if semver::Version::parse(&decoded.version).is_err() {
        return Err(invalid(
            "the manifest version is not a version number like 0.2.0",
        ));
    }
    let usable = |a: &hive_proto::release::Artifact| {
        a.package == Package::Full && !a.url.is_empty() && a.sha256.len() == 64
    };
    if !decoded.artifacts.iter().any(usable) {
        return Err(invalid("the manifest has no full agent package"));
    }
    Ok(decoded)
}

fn artifact_platform(target: &str) -> Option<Platform> {
    if target.contains("-linux-") {
        Some(Platform::Linux)
    } else if target.contains("-windows-") {
        Some(Platform::Windows)
    } else if target.contains("-apple-darwin") {
        Some(Platform::Macos)
    } else {
        None
    }
}

/// From the desk's device list: every live C goes into the last batch by name (the desk
/// counts only main-network devices in percentages, and a B can only hand an update to a
/// C the signed order names), and every canary must have a package for its platform, or
/// the rollout would wait forever on a device that never updates.
pub fn rollout_targets(
    devices: &[DeviceView],
    canary: &[DeviceId],
    manifest: &ReleaseManifest,
) -> anyhow::Result<RolloutTargets> {
    use hive_proto::device::DeviceStatus;
    let has = |platform: Platform, package: Package| {
        manifest
            .artifacts
            .iter()
            .any(|a| a.package == package && artifact_platform(&a.target) == Some(platform))
    };
    let mut t = RolloutTargets::default();
    for id in canary {
        let Some(d) = devices.iter().find(|d| &d.device_id == id) else {
            return Err(invalid(format!("canary {id} is not a known device")));
        };
        if matches!(d.status, DeviceStatus::Revoked | DeviceStatus::Pending) {
            return Err(invalid(format!("canary {id} is not an active device")));
        }
        // The owner's devices only prompt (plan 13): a canary must update by itself.
        if d.role == Role::X {
            return Err(invalid(format!(
                "canary {id} is one of the owner's devices; they only get a prompt, pick another canary"
            )));
        }
        // A device never installs an older version, nor a prerelease while it runs a
        // stable one (update.rs): such a canary would never report the new version.
        if let Some(running) = d.agent_version.as_deref()
            && running != manifest.version
            && !crate::update::newer_than(&manifest.version, running)
        {
            return Err(invalid(format!(
                "canary {id} runs {running} and would not install {}",
                manifest.version
            )));
        }
        let package = if d.role == Role::C {
            Package::Compact
        } else {
            Package::Full
        };
        match d.platform {
            p @ (Platform::Linux | Platform::Windows | Platform::Macos) => {
                if !has(p, package) {
                    return Err(invalid(format!(
                        "the manifest has no {package:?} package for canary {id} ({p:?})"
                    )));
                }
            }
            _ => t
                .warnings
                .push(format!("金丝雀 {id} 的平台未知，请确认清单里有它能用的包")),
        }
    }
    let compact = manifest
        .artifacts
        .iter()
        .any(|a| a.package == Package::Compact);
    for d in devices {
        let live = matches!(d.status, DeviceStatus::Active | DeviceStatus::Disconnected);
        if d.role != Role::C || d.manager.is_none() || !live || canary.contains(&d.device_id) {
            continue;
        }
        if compact {
            t.lines.push(d.device_id.clone());
        } else {
            t.lines_without_package.push(d.device_id.clone());
        }
    }
    t.lines.sort();
    t.lines.dedup();
    Ok(t)
}

/// Build and sign a `RolloutOrder` for a signed release manifest (A only): the canary
/// batch, then [`ROLLOUT_BATCHES`]; the last batch also names `lines` (C devices).
pub fn build_rollout_order(
    agent: &Agent,
    manifest: &Signed<ReleaseManifest>,
    canary: Vec<DeviceId>,
    lines: Vec<DeviceId>,
    wait_secs: u64,
) -> anyhow::Result<(RolloutOrder, Signed<RolloutOrder>)> {
    let (id, me) = require_role(agent, &[Role::A])?;
    if canary.is_empty() {
        return Err(invalid(
            "name at least one canary device: it gets the update first and must stay healthy before the next batch",
        ));
    }
    if wait_secs > i64::MAX as u64 {
        return Err(invalid("wait_secs is too large"));
    }
    let decoded = open_manifest(agent, manifest)?;
    let payload = manifest
        .payload_bytes()
        .map_err(|_| invalid("invalid release manifest"))?;
    let mut stages = vec![RolloutStage {
        devices: canary,
        percent: 0,
        wait_secs: 0,
    }];
    for percent in ROLLOUT_BATCHES {
        stages.push(RolloutStage {
            devices: vec![],
            percent,
            wait_secs,
        });
    }
    if let Some(last) = stages.last_mut() {
        last.devices = lines;
    }
    let order = RolloutOrder {
        v: hive_proto::PROTO_VERSION,
        id: hive_crypto::new_nonce(),
        version: decoded.version,
        manifest_sha256: hive_crypto::sha256_hex(&payload),
        stages,
        issuer: me.device_id,
        issued_at: crate::now(),
    };
    let signed = id.key.sign(&order);
    Ok((order, signed))
}

/// `hive update push` → sign a rollout order and send `rollout.start` to the front desk.
/// `replace` supersedes a rollout that is still in progress (otherwise the desk refuses).
pub async fn start_rollout(
    agent: &Arc<Agent>,
    manifest: Signed<ReleaseManifest>,
    canary: Vec<DeviceId>,
    wait_secs: u64,
    replace: bool,
) -> anyhow::Result<RolloutStarted> {
    require_role(agent, &[Role::A])?;
    let decoded = open_manifest(agent, &manifest)?;
    let (status, body) = agent.desk.ui_query("/ui/v1/devices").await.map_err(|_| {
        crate::dispatch::err(
            ErrorCode::Unavailable,
            "could not read the device list from the front desk",
        )
    })?;
    let devices: Vec<DeviceView> = (status == 200)
        .then(|| serde_json::from_value(body).ok())
        .flatten()
        .ok_or_else(|| {
            crate::dispatch::err(
                ErrorCode::Unavailable,
                "could not read the device list from the front desk",
            )
        })?;
    let targets = rollout_targets(&devices, &canary, &decoded)?;
    let (order, signed) =
        build_rollout_order(agent, &manifest, canary, targets.lines.clone(), wait_secs)?;
    let d = crate::outgoing::to_desk(
        agent,
        Action::RolloutStart,
        &RolloutStartParams {
            manifest,
            order: signed,
            replace,
        },
    )
    .await?;
    if !d.ok {
        return Err(d
            .error
            .unwrap_or_else(|| {
                crate::dispatch::err(ErrorCode::Conflict, "front desk refused the rollout")
            })
            .into());
    }
    agent.audit.record(
        AuditKind::Update,
        Some(&order.issuer),
        None,
        format!("started rollout {} for {}", order.id, order.version),
        serde_json::json!({ "order_id": order.id, "version": order.version, "replace": replace }),
    );
    Ok(RolloutStarted {
        order_id: order.id,
        version: order.version,
        lines: targets.lines,
        lines_without_package: targets.lines_without_package,
        warnings: targets.warnings,
        result: d.result,
    })
}
