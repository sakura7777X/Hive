//! Access requests, approvals and grants (plan §11.2, decision D-05).

use std::sync::Arc;

use hive_proto::audit::AuditKind;
use hive_proto::badge::BadgeBody;
use hive_proto::envelope::{Action, ErrorBody, ErrorCode};
use hive_proto::grant::{
    AccessRequest, Approval, ApprovalDecision, Grant, GrantOrigin, GrantsCreateParams,
    GrantsRevokeParams, PendingRequest, RequestKind, RequestSyncParams,
};
use hive_proto::ids::{DeviceId, Nonce, Recipient};
use hive_proto::policy::{Capability, Decision, PolicyInput, decide};
use hive_proto::signed::Signed;
use hive_proto::ui::{GrantList, InboxItem, InboxState};
use rusqlite::{OptionalExtension, params};

use crate::agent::Agent;
use crate::dispatch::{Checked, err};
use crate::identity::Identity;

type Handled = Result<(serde_json::Value, Option<Vec<u8>>), ErrorBody>;

fn state_str(s: InboxState) -> &'static str {
    match s {
        InboxState::Pending => "pending",
        InboxState::Approved => "approved",
        InboxState::Denied => "denied",
        InboxState::Expired => "expired",
    }
}

fn parse_state(s: &str) -> InboxState {
    match s {
        "approved" => InboxState::Approved,
        "denied" => InboxState::Denied,
        "expired" => InboxState::Expired,
        _ => InboxState::Pending,
    }
}

/// Requests addressed to this device, newest first.
pub fn inbox(agent: &Agent) -> Vec<InboxItem> {
    let me_name = agent.identity().map(|i| i.name).unwrap_or_default();
    let now = crate::now();
    let rows: Vec<(String, String, i64, i64)> = agent
        .store
        .with(|c| {
            let mut st = c.prepare("SELECT signed, state, received_at, expires_at FROM inbox ORDER BY received_at DESC LIMIT 200")?;
            let r = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
            Ok(r.filter_map(|x| x.ok()).collect())
        })
        .unwrap_or_default();
    rows.into_iter()
        .filter_map(|(signed, state, received, expires)| {
            let s: Signed<AccessRequest> = serde_json::from_str(&signed).ok()?;
            let req = s.decode_unverified().ok()?;
            let mut st = parse_state(&state);
            if st == InboxState::Pending && expires < now {
                st = InboxState::Expired;
            }
            Some(InboxItem {
                id: req.id.clone(),
                from_name: agent.directory.name_of(&req.from),
                to_name: me_name.clone(),
                request: req,
                signed: s,
                state: st,
                cc_owner: false,
                received_at: received,
            })
        })
        .collect()
}

fn set_state(agent: &Agent, id: &Nonce, s: InboxState) {
    let _ = agent.store.with(|c| {
        c.execute(
            "UPDATE inbox SET state = ?1 WHERE id = ?2",
            params![state_str(s), id.as_str()],
        )
        .map(|_| ())
    });
}

/// Someone asked this device for access (or a C asked its B for something).
pub async fn receive_request(agent: &Arc<Agent>, c: &Checked, p: &serde_json::Value) -> Handled {
    let signed: Signed<AccessRequest> = serde_json::from_value(p.clone())
        .map_err(|_| err(ErrorCode::Invalid, "expected a signed request"))?;
    store_request(agent, &c.me, &c.opened.sender, signed, crate::now())
}

/// Pull signed data with a new server letter. Never dispatch an old envelope.
pub(crate) async fn sync_pending(agent: &Agent) -> anyhow::Result<()> {
    let (id, me) = agent.me()?;
    let root = id.root.ok_or_else(|| anyhow::anyhow!("no trust anchor"))?;
    let mut page = RequestSyncParams::default();
    loop {
        let reply = crate::outgoing::to_desk(agent, Action::RequestSync, &page).await?;
        anyhow::ensure!(reply.ok, "request sync refused");
        let records: Vec<PendingRequest> = serde_json::from_value(reply.result)?;
        if records.is_empty() {
            return Ok(());
        }
        for PendingRequest { signed, chain } in records {
            let cursor = signed.decode_unverified()?.id;
            anyhow::ensure!(
                page.after
                    .as_ref()
                    .is_none_or(|n| n.as_str() < cursor.as_str()),
                "invalid inbox cursor"
            );
            page.after = Some(cursor);
            let now = crate::now();
            let Ok(sender) =
                hive_crypto::verify_chain(&chain, &root, now, &agent.revocations.read().unwrap())
            else {
                continue;
            };
            if decide(&PolicyInput {
                caller_role: sender.role(),
                caller_id: sender.device_id(),
                caller_manager: sender.manager(),
                target_role: me.role,
                target_id: &me.device_id,
                target_manager: me.manager.as_ref(),
                cap: Capability::Request,
                settings: agent.policy_settings(),
            }) == Decision::Allow
            {
                let _ = store_request(agent, &me, &sender, signed, now);
            }
        }
    }
}

fn store_request(
    agent: &Agent,
    me: &BadgeBody,
    sender: &hive_crypto::VerifiedChain,
    signed: Signed<AccessRequest>,
    now: i64,
) -> Handled {
    let req: AccessRequest = hive_crypto::verify_by(&signed, sender.pubkey())
        .map_err(|e| err(e.code(), e.to_string()))?;
    if req.v != hive_proto::PROTO_VERSION
        || &req.from != sender.device_id()
        || req.to != me.device_id
        || req.expires_at < now
        || req.issued_at > now + hive_proto::limits::MAX_CLOCK_SKEW_SECS
        || req.expires_at < req.issued_at
    {
        return Err(err(ErrorCode::Invalid, "request does not match its letter"));
    }
    let inserted = agent
        .store
        .with(|cn| {
            cn.execute(
                "INSERT OR IGNORE INTO inbox (id, from_dev, signed, state, received_at, expires_at) VALUES (?1, ?2, ?3, 'pending', ?4, ?5)",
                params![req.id.as_str(), req.from.as_str(), serde_json::to_string(&signed).unwrap_or_default(), now, req.expires_at],
            )
        })
        .map_err(|e| err(ErrorCode::Internal, e.to_string()))?;
    if inserted > 0 {
        let what = match &req.kind {
            RequestKind::Access { scopes, ttl_secs } => format!(
                "申请 {} ，时长 {} 分钟",
                scopes
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join("、"),
                ttl_secs / 60
            ),
            RequestKind::Application { text } => text.chars().take(120).collect(),
        };
        agent.notify(
            hive_proto::ws::NotifyLevel::Warning,
            "request",
            "新的申请",
            format!(
                "{}：{what}（{}）",
                agent.directory.name_of(&req.from),
                req.reason
            ),
        );
        agent.audit.record(
            AuditKind::RequestSubmit,
            Some(&req.from),
            Some(&me.device_id),
            format!("request from {}", req.from),
            serde_json::json!({ "request_id": req.id, "kind": req.kind }),
        );
        if let Some(hook) = agent.cfg.wake_hook.clone() {
            // D-05: optional local command to wake the agent framework. No secrets passed.
            let id = req.id.to_string();
            tokio::spawn(async move {
                let mut cmd = if cfg!(windows) {
                    let mut c = tokio::process::Command::new("cmd");
                    c.args(["/C", &hook]);
                    c
                } else {
                    let mut c = tokio::process::Command::new("sh");
                    c.args(["-c", &hook]);
                    c
                };
                let _ = cmd
                    .env("HIVE_REQUEST_ID", id)
                    .kill_on_drop(true)
                    .status()
                    .await;
            });
        }
    }
    Ok((serde_json::Value::Bool(true), None))
}

/// Issue the grant an approved request asked for and send it to the requester.
async fn grant_from_approval(
    agent: &Arc<Agent>,
    id: &Identity,
    req: &AccessRequest,
    a: &Approval,
) -> Result<Option<Signed<Grant>>, ErrorBody> {
    let ApprovalDecision::Approve { scopes, ttl_secs } = &a.decision else {
        return Ok(None);
    };
    let (asked, asked_ttl) = match &req.kind {
        RequestKind::Access { scopes, ttl_secs } => (scopes.clone(), *ttl_secs),
        RequestKind::Application { .. } => return Ok(None), // applications are handled by people/agents, no grant
    };
    let given: Vec<Capability> = scopes
        .iter()
        .copied()
        .filter(|s| asked.contains(s))
        .collect();
    let ttl = (*ttl_secs).min(asked_ttl).max(60);
    let signed = agent
        .grants
        .issue(
            &id.key,
            &id.device_id,
            &req.from,
            given,
            Some(ttl),
            GrantOrigin::Approval {
                request_id: req.id.clone(),
                approver: a.approver.clone(),
            },
            Some(req.reason.clone()),
            crate::now(),
        )
        .map_err(|e| err(ErrorCode::Invalid, e.to_string()))?;
    let agent2 = agent.clone();
    let to = req.from.clone();
    let s2 = signed.clone();
    tokio::spawn(async move { deliver_grant(&agent2, &to, s2).await });
    Ok(Some(signed))
}

fn find_request(agent: &Agent, request_id: &Nonce) -> Option<(AccessRequest, String)> {
    let row: Option<(String, String)> = agent
        .store
        .with(|c| {
            c.query_row(
                "SELECT signed, state FROM inbox WHERE id = ?1",
                params![request_id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
        })
        .ok()
        .flatten();
    let (signed, state) = row?;
    let s: Signed<AccessRequest> = serde_json::from_str(&signed).ok()?;
    Some((s.decode_unverified().ok()?, state))
}

/// Apply an approval/denial (already checked). Shared by remote and local decisions.
async fn apply_decision(agent: &Arc<Agent>, id: &Identity, a: &Approval) -> Handled {
    let (req, state) = find_request(agent, &a.request_id)
        .ok_or_else(|| err(ErrorCode::NotFound, "no such request"))?;
    if state != "pending" {
        return Err(err(ErrorCode::Conflict, "already decided"));
    }
    if req.from != a.requester || req.expires_at < crate::now() {
        return Err(err(ErrorCode::Invalid, "request mismatch or expired"));
    }
    let approve = matches!(a.decision, ApprovalDecision::Approve { .. });
    let grant = if approve {
        grant_from_approval(agent, id, &req, a).await?
    } else {
        None
    };
    set_state(
        agent,
        &req.id,
        if approve {
            InboxState::Approved
        } else {
            InboxState::Denied
        },
    );
    agent.audit.record(
        AuditKind::RequestDecide,
        Some(&a.approver),
        Some(&id.device_id),
        format!("{} request {} from {}", if approve { "approved" } else { "denied" }, req.id.short(), req.from),
        serde_json::json!({ "request_id": req.id, "grant": grant.as_ref().and_then(|g| g.decode_unverified().ok()).map(|g| g.id) }),
    );
    Ok((
        serde_json::to_value(grant.map(|g| g.decode_unverified().ok())).unwrap_or_default(),
        None,
    ))
}

/// An approval arrived (from the owner, or ourselves through another path).
pub async fn receive_decision(
    agent: &Arc<Agent>,
    opened: &hive_crypto::OpenedLetter,
    id: &Identity,
    me: &BadgeBody,
    p: &serde_json::Value,
) -> Handled {
    let signed: Signed<Approval> = serde_json::from_value(p.clone())
        .map_err(|_| err(ErrorCode::Invalid, "expected a signed approval"))?;
    let a = hive_crypto::check_approval(opened, &signed, me, crate::now())
        .map_err(|e| err(e.code(), e.to_string()))?;
    apply_decision(agent, id, &a).await
}

/// The local owner/agent of this device decides (CLI `hive approve`, desktop app).
pub async fn decide_local(
    agent: &Arc<Agent>,
    request_id: &Nonce,
    decision: ApprovalDecision,
) -> anyhow::Result<serde_json::Value> {
    let (id, _) = agent.me()?;
    let (req, _) =
        find_request(agent, request_id).ok_or_else(|| anyhow::anyhow!("no such request"))?;
    let a = Approval {
        v: hive_proto::PROTO_VERSION,
        id: hive_crypto::new_nonce(),
        request_id: request_id.clone(),
        target: id.device_id.clone(),
        requester: req.from.clone(),
        approver: id.device_id.clone(),
        decision,
        issued_at: crate::now(),
        expires_at: crate::now() + hive_proto::limits::APPROVAL_TTL_SECS,
    };
    let result = apply_decision(agent, &id, &a)
        .await
        .map(|(v, _)| v)
        .map_err(|e| anyhow::anyhow!(e.message))?;
    if matches!(a.decision, ApprovalDecision::Deny { .. }) {
        let signed = id.key.sign(&a);
        match crate::outgoing::to_desk(agent, Action::RequestDecide, &signed).await {
            Ok(reply) if !reply.ok => {
                tracing::warn!("desk refused local denial of {}", req.id.short());
            }
            Err(e) => {
                tracing::warn!(
                    "could not report local denial of {} to desk: {e}",
                    req.id.short()
                );
            }
            Ok(_) => {}
        }
    }
    Ok(result)
}

/// A device gave us a grant: remember it so we can attach it later.
pub fn receive_grant(
    agent: &Agent,
    opened: &hive_crypto::OpenedLetter,
    id: &Identity,
    p: &serde_json::Value,
) -> Handled {
    let signed: Signed<Grant> = serde_json::from_value(p.clone())
        .map_err(|_| err(ErrorCode::Invalid, "expected a signed grant"))?;
    let g = agent
        .grants
        .store_held(&signed, opened.sender.pubkey(), &id.device_id, crate::now())
        .map_err(|e| err(ErrorCode::Forbidden, e.to_string()))?;
    if &g.grantor != opened.sender.device_id() {
        agent.grants.drop_held(&g.id);
        return Err(err(ErrorCode::Forbidden, "grant from someone else"));
    }
    agent.notify(
        hive_proto::ws::NotifyLevel::Info,
        "grant",
        "获得授权",
        format!(
            "{} 给了你 {}",
            agent.directory.name_of(&g.grantor),
            g.scopes
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join("、")
        ),
    );
    Ok((serde_json::Value::Bool(true), None))
}

/// Send a grant to its grantee (road or desk).
pub async fn deliver_grant(agent: &Agent, to: &DeviceId, grant: Signed<Grant>) {
    let res = async {
        let t = crate::outgoing::target(agent, to)?;
        let letter = crate::outgoing::build(
            agent,
            Recipient::Device(to.clone()),
            Action::GrantDeliver,
            &grant,
            600,
            None,
            None,
        )?;
        crate::outgoing::send(agent, &t, letter).await
    }
    .await;
    if let Err(e) = res {
        tracing::warn!("could not deliver grant to {to}: {e}");
    }
}

/// The owner managing this X device's switches through a letter (X → X).
pub async fn grants_letter(
    agent: &Arc<Agent>,
    c: &Checked,
    action: Action,
    p: &serde_json::Value,
) -> Handled {
    match action {
        Action::GrantsList => {
            let list = GrantList {
                device: c.me.device_id.clone(),
                grants: agent.grants.list(200),
            };
            Ok((serde_json::to_value(list).unwrap_or_default(), None))
        }
        Action::GrantsCreate => {
            let gp: GrantsCreateParams = serde_json::from_value(p.clone())
                .map_err(|_| err(ErrorCode::Invalid, "bad parameters"))?;
            let view = create_grant(agent, gp)
                .await
                .map_err(|e| err(ErrorCode::Invalid, e.to_string()))?;
            Ok((view, None))
        }
        Action::GrantsRevoke => {
            let rp: GrantsRevokeParams = serde_json::from_value(p.clone())
                .map_err(|_| err(ErrorCode::Invalid, "bad parameters"))?;
            let n = revoke_grants(
                agent,
                rp.grant_id.as_ref(),
                Some(c.opened.sender.device_id()),
            )
            .map_err(|e| err(ErrorCode::Internal, e.to_string()))?;
            Ok((serde_json::json!({ "revoked": n }), None))
        }
        _ => Err(err(ErrorCode::Invalid, "unsupported")),
    }
}

/// Owner toggles a switch: issue a grant about this device and send it to the grantee.
pub async fn create_grant(
    agent: &Arc<Agent>,
    gp: GrantsCreateParams,
) -> anyhow::Result<serde_json::Value> {
    let (id, _) = agent.me()?;
    let signed = agent.grants.issue(
        &id.key,
        &id.device_id,
        &gp.grantee,
        gp.scopes,
        gp.ttl_secs,
        GrantOrigin::Toggle,
        gp.reason,
        crate::now(),
    )?;
    let g = signed.decode_unverified()?;
    agent.audit.record(
        AuditKind::GrantCreate,
        Some(&id.device_id),
        Some(&gp.grantee),
        format!(
            "granted {} to {}",
            g.scopes
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(","),
            gp.grantee
        ),
        serde_json::json!({ "grant_id": g.id, "expires_at": g.expires_at }),
    );
    let agent2 = agent.clone();
    let to = gp.grantee.clone();
    tokio::spawn(async move { deliver_grant(&agent2, &to, signed).await });
    Ok(serde_json::to_value(hive_proto::grant::GrantView {
        grant: g,
        revoked: false,
    })?)
}

pub fn revoke_grants(
    agent: &Agent,
    id: Option<&Nonce>,
    by: Option<&DeviceId>,
) -> anyhow::Result<usize> {
    let n = agent.grants.revoke(id)?;
    let me = agent.identity().map(|i| i.device_id);
    agent.audit.record(
        AuditKind::GrantRevoke,
        by.or(me.as_ref()),
        me.as_ref(),
        match id {
            Some(g) => format!("revoked grant {}", g.short()),
            None => format!("revoked all grants ({n})"),
        },
        serde_json::Value::Null,
    );
    Ok(n)
}

/// Ask another device for access (always through the desk, so the owner gets a copy — D-05).
pub async fn submit_request(
    agent: &Agent,
    to: &DeviceId,
    kind: RequestKind,
    reason: String,
    ttl_secs: i64,
) -> anyhow::Result<AccessRequest> {
    let (id, _) = agent.me()?;
    let now = crate::now();
    let req = AccessRequest {
        v: hive_proto::PROTO_VERSION,
        id: hive_crypto::new_nonce(),
        from: id.device_id.clone(),
        to: to.clone(),
        kind,
        reason,
        issued_at: now,
        expires_at: now + ttl_secs.clamp(60, 7 * 86_400),
    };
    let signed = id.key.sign(&req);
    let t = crate::outgoing::target(agent, to)?;
    let letter = crate::outgoing::build(
        agent,
        Recipient::Device(to.clone()),
        Action::RequestSubmit,
        &signed,
        hive_proto::limits::ENVELOPE_MAX_TTL_SECS,
        None,
        None,
    )?;
    // Prefer the desk (CC to the owner); fall back to the road if the desk is down.
    let state = if agent.desk.is_connected() {
        agent.desk.queue_request(letter).await?;
        "queued"
    } else {
        crate::outgoing::into_result(crate::outgoing::send(agent, &t, letter).await?)?;
        "delivered"
    };
    let raw = serde_json::to_string(&signed)?;
    agent.store.with(|c| {
        c.execute(
            "INSERT INTO outbox (id, to_dev, signed, state, sent_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![req.id.as_str(), to.as_str(), raw, state, now],
        )
        .map(|_| ())
    })?;
    Ok(req)
}
