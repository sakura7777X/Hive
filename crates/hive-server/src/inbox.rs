use crate::{
    db::{all, get, put},
    now,
    roster::Device,
    state::Ctx,
};
use anyhow::{Context, Result, ensure};
use hive_crypto::{OpenedLetter, check_approval, verify_by};
use hive_proto::{
    DeviceId, Role, Signed,
    envelope::Action,
    grant::{AccessRequest, Approval, ApprovalDecision, Grant, GrantOrigin},
    ui::{InboxItem, InboxState, UiEvent},
    ws::NotifyLevel,
};
use rusqlite::Connection;

pub fn visible(item: &InboxItem, id: &DeviceId, role: Role) -> bool {
    &item.request.to == id || role == Role::X
}
pub fn items(db: &Connection, id: &DeviceId, role: Role) -> Result<Vec<InboxItem>> {
    let mut items = all::<InboxItem>(db, "inbox")?;
    items.retain(|i| visible(i, id, role));
    for i in &mut items {
        if i.state == InboxState::Pending && i.request.expires_at < now() {
            i.state = InboxState::Expired;
        }
    }
    Ok(items)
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
                "New access request",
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
