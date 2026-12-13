use crate::{
    enroll::{self, Ticket},
    fallback,
    http::Fault,
    revocation, rollout,
    roster::{self, Device},
    state::Ctx,
    web_auth,
};
use anyhow::{Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use hive_crypto::OpenedLetter;
use hive_proto::{
    Role,
    audit::AuditKind,
    envelope::{
        Action, DeskReply, ErrorCode, InviteRegisterParams, MetaSetParams, RelayFallbackParams,
        WebInviteParams,
    },
    limits::AVATAR_MAX,
};
use serde_json::from_value;

pub fn execute(ctx: &mut Ctx, opened: OpenedLetter) -> Result<DeskReply> {
    let a = opened.sender.leaf;
    let e = opened.envelope;
    let id = &a.device_id;
    let p = e.params;
    match (e.action, a.role) {
        (Action::MetaSet, Role::A | Role::X) => {
            let p: MetaSetParams = from_value(p)?;
            let mut d = Device::load(ctx.db, &p.device)?;
            if let Some(name) = p.name {
                ensure!(!name.trim().is_empty() && name.len() <= 256);
                d.meta.name = name;
            }
            if let Some(note) = p.note {
                ensure!(note.len() <= 4096);
                d.meta.note = note;
            }
            if let Some(url) = p.avatar {
                if !url.is_empty() {
                    let Some(data) = url
                        .strip_prefix("data:image/png;base64,")
                        .or_else(|| url.strip_prefix("data:image/webp;base64,"))
                    else {
                        bail!(Fault(ErrorCode::Invalid))
                    };
                    ensure!(
                        STANDARD.decode(data)?.len() <= AVATAR_MAX,
                        Fault(ErrorCode::TooLarge)
                    );
                }
                d.meta.avatar = (!url.is_empty()).then_some(url);
            }
            d.save(ctx)?;
            roster::changed(ctx)?;
            ctx.audit(
                AuditKind::MetaSet,
                Some(id),
                Some(d.id()),
                "Device metadata updated",
            )?;
        }
        (Action::InviteRegister, Role::A) => enroll::register(
            ctx,
            &a,
            Ticket::Agent(from_value::<InviteRegisterParams>(p)?.invite),
        )?,
        (Action::WebInvite, Role::A) => enroll::register(
            ctx,
            &a,
            Ticket::Web(from_value::<WebInviteParams>(p)?.invite),
        )?,
        (Action::WebUnban, Role::A) => web_auth::unban(ctx, Some(id), from_value(p)?)?,
        (Action::RolloutStart, Role::A) => rollout::start(ctx, &a, from_value(p)?)?,
        (Action::RelayFallback, Role::A | Role::X) => {
            fallback::tick(ctx, Some((id, from_value::<RelayFallbackParams>(p)?.mode)))?
        }
        (Action::HeldRelease, Role::X) => revocation::release(ctx, id, from_value(p)?)?,
        _ => bail!(Fault(ErrorCode::Forbidden)),
    }
    Ok(DeskReply {
        in_reply_to: e.id,
        ok: true,
        error: None,
        result: serde_json::Value::Null,
    })
}
