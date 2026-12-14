//! Chief-agent (A) duties: invites, signing badges for new devices and browsers, renewing
//! badges, revoking. Runs automatically on A's machine — no AI session has to be awake.

use std::sync::Arc;

use hive_crypto::issue::{IssuerKey, issue_badge, renew_badge};
use hive_crypto::verify_by;
use hive_proto::audit::AuditKind;
use hive_proto::badge::{BadgeBody, BadgeChain, HolderKind, Issuer, default_validity_secs};
use hive_proto::envelope::{
    Action, ErrorCode, InviteRegisterParams, RolloutStartParams, WebInviteParams, WebInviteResult,
};
use hive_proto::ids::{DeviceId, Nonce, Role};
use hive_proto::invite::{
    INVITE_CODE_PREFIX, Invite, InviteCode, PendingEnrollment, PendingWebEnrollment, WebInvite,
};
use hive_proto::release::{ReleaseManifest, RolloutOrder, RolloutStage};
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
    let entry = agent
        .directory
        .get(target)
        .ok_or_else(|| anyhow::anyhow!("unknown device {target}"))?;
    match me.role {
        Role::A => anyhow::ensure!(
            entry.role != Role::A,
            "only the owner's root key can remove a chief agent"
        ),
        Role::B => anyhow::ensure!(
            entry.role == Role::C && entry.manager.as_ref() == Some(&me.device_id),
            "you can only remove your own clients"
        ),
        _ => unreachable!(),
    }
    let rev = Revocation {
        v: hive_proto::PROTO_VERSION,
        id: hive_crypto::new_nonce(),
        target_device: target.clone(),
        target_pubkey: entry.pubkey.clone(),
        target_role: entry.role,
        target_manager: entry.manager.clone(),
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

/// Result of `POST /cli/v1/rollout`.
#[derive(Debug, serde::Serialize)]
pub struct RolloutStarted {
    pub order_id: Nonce,
    pub version: String,
    pub result: serde_json::Value,
}

/// Build and sign a `RolloutOrder` for a signed release manifest (A only).
pub fn build_rollout_order(
    agent: &Agent,
    manifest: &Signed<ReleaseManifest>,
    canary: Vec<DeviceId>,
    wait_secs: u64,
) -> anyhow::Result<(RolloutOrder, Signed<RolloutOrder>)> {
    let (id, me) = require_role(agent, &[Role::A])?;
    if wait_secs > i64::MAX as u64 {
        return Err(crate::dispatch::err(ErrorCode::Invalid, "wait_secs is too large").into());
    }
    let decoded = match agent.update_key.as_ref() {
        Some(key) => verify_by(manifest, key).map_err(|_| {
            crate::dispatch::err(
                ErrorCode::Invalid,
                "manifest signature does not match the update key",
            )
        })?,
        None => manifest
            .decode_unverified()
            .map_err(|_| crate::dispatch::err(ErrorCode::Invalid, "invalid release manifest"))?,
    };
    if decoded.v != hive_proto::PROTO_VERSION || decoded.version.trim().is_empty() {
        return Err(crate::dispatch::err(ErrorCode::Invalid, "invalid release manifest").into());
    }
    let payload = manifest
        .payload_bytes()
        .map_err(|_| crate::dispatch::err(ErrorCode::Invalid, "invalid release manifest"))?;
    let stages = if canary.is_empty() {
        vec![RolloutStage {
            devices: vec![],
            percent: 100,
            wait_secs: 0,
        }]
    } else {
        vec![
            RolloutStage {
                devices: canary,
                percent: 0,
                wait_secs: 0,
            },
            RolloutStage {
                devices: vec![],
                percent: 100,
                wait_secs,
            },
        ]
    };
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
pub async fn start_rollout(
    agent: &Arc<Agent>,
    manifest: Signed<ReleaseManifest>,
    canary: Vec<DeviceId>,
    wait_secs: u64,
) -> anyhow::Result<RolloutStarted> {
    let (order, signed) = build_rollout_order(agent, &manifest, canary, wait_secs)?;
    let d = crate::outgoing::to_desk(
        agent,
        Action::RolloutStart,
        &RolloutStartParams {
            manifest,
            order: signed,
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
        serde_json::json!({ "order_id": order.id, "version": order.version }),
    );
    Ok(RolloutStarted {
        order_id: order.id,
        version: order.version,
        result: d.result,
    })
}
