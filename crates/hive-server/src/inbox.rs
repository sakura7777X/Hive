use crate::{
    db::{all, get, put, query},
    http::Fault,
    now,
    roster::Device,
    state::Ctx,
};
use anyhow::{Context, Result, ensure};
use hive_crypto::{OpenedLetter, check_approval, verify_by};
use hive_proto::{
    DeviceId, Role, Signed,
    audit::AuditKind,
    envelope::{Action, ErrorCode},
    grant::{
        AccessRequest, Approval, ApprovalDecision, Grant, GrantOrigin, PendingRequest,
        RequestSyncParams,
    },
    ui::{InboxItem, InboxState, UiEvent},
    ws::NotifyLevel,
};
use rusqlite::Connection;
use std::collections::HashSet;

pub fn visible(item: &InboxItem, id: &DeviceId, role: Role) -> bool {
    &item.request.to == id || role == Role::X
}

pub fn pending(
    ctx: &Ctx,
    id: &DeviceId,
    p: RequestSyncParams,
    at: i64,
) -> Result<Vec<PendingRequest>> {
    if !Device::find(ctx.db, id)?.is_some_and(|d| !d.revoked) {
        return Ok(vec![]);
    }
    let mut after = p.after.as_ref().map_or(String::new(), |n| n.to_string());
    let mut out = Vec::new();
    while out.len() < 16 {
        let page: Vec<InboxItem> = query(
            ctx.db,
            "SELECT doc FROM records WHERE bucket='inbox' AND id>?1
             AND json_extract(doc,'$.request.to')=?2 AND json_extract(doc,'$.state')='pending'
             AND json_extract(doc,'$.request.expires_at')>=?3 ORDER BY id LIMIT 16",
            rusqlite::params![after, id.as_str(), at],
        )?;
        if page.is_empty() {
            break;
        }
        for item in page {
            after = item.id.to_string();
            let Some(sender) = Device::find(ctx.db, &item.request.from)? else {
                continue;
            };
            if sender.revoked {
                continue;
            }
            out.push(PendingRequest {
                signed: item.signed,
                chain: sender.chain,
            });
            if out.len() == 16 {
                break;
            }
        }
    }
    Ok(out)
}
pub fn items(db: &Connection, id: &DeviceId, role: Role) -> Result<Vec<InboxItem>> {
    let active: HashSet<DeviceId> = Device::all(db)?
        .into_iter()
        .filter(|d| !d.revoked)
        .map(|d| d.badge.device_id)
        .collect();
    let mut items = all::<InboxItem>(db, "inbox")?;
    items.retain(|i| visible(i, id, role));
    let t = now();
    for i in &mut items {
        if i.state == InboxState::Pending
            && (i.request.expires_at < t
                || !active.contains(&i.request.from)
                || !active.contains(&i.request.to))
        {
            i.state = InboxState::Expired;
        }
    }
    Ok(items)
}

/// Target device reports a local denial to the desk (`request.decide` to `"server"`).
/// Approvals are strictly refused here: approvals reach the desk via the target's signed grant.
pub fn deny_from_target(ctx: &mut Ctx, o: &OpenedLetter) -> Result<()> {
    let e = &o.envelope;
    let raw = e.params.get("approval").unwrap_or(&e.params).clone();
    let signed: Signed<Approval> = serde_json::from_value(raw)?;
    let target = Device::load(ctx.db, &o.sender.leaf.device_id)?;
    ensure!(!target.revoked, Fault(ErrorCode::Forbidden));
    let t = now();
    let a =
        check_approval(o, &signed, &target.badge, t).map_err(|_| Fault(ErrorCode::Forbidden))?;
    ensure!(a.v == hive_proto::PROTO_VERSION, Fault(ErrorCode::Invalid));
    ensure!(
        matches!(a.decision, ApprovalDecision::Deny { .. }),
        Fault(ErrorCode::Forbidden)
    );
    let mut item: InboxItem =
        get(ctx.db, "inbox", a.request_id.as_str())?.context(Fault(ErrorCode::NotFound))?;
    ensure!(
        item.request.to == o.sender.leaf.device_id
            && item.request.to == a.target
            && item.request.from == a.requester,
        Fault(ErrorCode::Forbidden)
    );
    let requester_active = Device::find(ctx.db, &item.request.from)?.is_some_and(|d| !d.revoked);
    ensure!(
        item.state == InboxState::Pending && item.request.expires_at >= t && requester_active,
        Fault(ErrorCode::Conflict)
    );
    item.state = InboxState::Denied;
    put(ctx.db, "inbox", item.id.as_str(), &item)?;
    ctx.event(UiEvent::Inbox { item });
    ctx.audit(
        AuditKind::RequestDecide,
        Some(&o.sender.leaf.device_id),
        Some(&o.sender.leaf.device_id),
        "Request denied on target",
    )
}
pub fn record(ctx: &mut Ctx, o: &OpenedLetter, to: &Device) -> Result<()> {
    let e = &o.envelope;
    let key = o.sender.pubkey();
    let parse = |field: &str| e.params.get(field).unwrap_or(&e.params).clone();
    let item = match e.action {
        Action::RequestSubmit => {
            let signed: Signed<AccessRequest> = serde_json::from_value(parse("request"))?;
            let r = verify_by(&signed, key)?;
            ensure!(
                r.v == 1
                    && r.from == e.from
                    && &r.to == to.id()
                    && r.expires_at >= now()
                    && r.issued_at <= now() + 90
            );
            ensure!(get::<InboxItem>(ctx.db, "inbox", r.id.as_str())?.is_none());
            ctx.notify(
                "request",
                "新的权限申请",
                Some(&r.from),
                NotifyLevel::Warning,
            )?;
            InboxItem {
                id: r.id.clone(),
                from_name: Device::load(ctx.db, &r.from)?.meta.name,
                to_name: to.meta.name.clone(),
                request: r,
                signed,
                state: InboxState::Pending,
                cc_owner: true,
                received_at: now(),
            }
        }
        Action::RequestDecide => {
            let signed: Signed<Approval> = serde_json::from_value(parse("approval"))?;
            let a = check_approval(o, &signed, &to.badge, now())?;
            let mut i: InboxItem =
                get(ctx.db, "inbox", a.request_id.as_str())?.context("unknown request")?;
            ensure!(
                i.request.from == a.requester
                    && i.request.to == a.target
                    && i.request.expires_at >= now()
                    && i.state == InboxState::Pending
            );
            i.state = match a.decision {
                ApprovalDecision::Approve { .. } => InboxState::Approved,
                ApprovalDecision::Deny { .. } => InboxState::Denied,
            };
            i
        }
        Action::GrantDeliver => {
            let signed: Signed<Grant> = serde_json::from_value(parse("grant"))?;
            let g = verify_by(&signed, key)?;
            ensure!(
                g.v == 1
                    && g.grantor == e.from
                    && &g.grantee == to.id()
                    && g.scopes.iter().all(|s| s.grantable())
            );
            put(ctx.db, "grant", g.id.as_str(), &g)?;
            // A local approval sends a signed grant, not a separate request.decide.
            // Only the target can resolve the desk's copy of that same request.
            let GrantOrigin::Approval { request_id, .. } = &g.origin else {
                return Ok(());
            };
            let Some(mut i) = get::<InboxItem>(ctx.db, "inbox", request_id.as_str())? else {
                return Ok(());
            };
            if i.state != InboxState::Pending
                || i.request.to != g.grantor
                || i.request.from != g.grantee
            {
                return Ok(());
            }
            i.state = InboxState::Approved;
            i
        }
        _ => return Ok(()),
    };
    put(ctx.db, "inbox", item.id.as_str(), &item)?;
    ctx.event(UiEvent::Inbox { item });
    Ok(())
}
