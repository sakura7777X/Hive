use crate::{
    enroll::{self, Ticket},
    fallback,
    holds::{self, Outcome},
    http::Fault,
    phone, rekey, relay_nodes, rollout,
    roster::{self, Device},
    state::Ctx,
    web_auth,
};
use anyhow::{Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use hive_crypto::{OpenedLetter, verify_by};
use hive_proto::{
    Role, Signed,
    audit::AuditKind,
    badge::HolderKind,
    device::GeoHint,
    envelope::{
        Action, DeskReply, Envelope, ErrorBody, ErrorCode, InviteRegisterParams, MetaSetParams,
        RelayFallbackParams, RelayNodesParams, WebInviteParams, WebInviteResult,
    },
    limits::AVATAR_MAX,
};
use serde_json::from_value;

pub fn execute(ctx: &mut Ctx, opened: OpenedLetter) -> Result<DeskReply> {
    let a = opened.sender.leaf.clone();
    let id = &a.device_id;
    let action = opened.envelope.action;
    let env_id = opened.envelope.id.clone();
    let mut result = serde_json::Value::Null;
    let mut outcome = Outcome::Applied;
    match (action, a.role) {
        (Action::ExecResult, _) if a.holder == HolderKind::Agent => {
            result = serde_json::to_value(crate::mailbox::lookup(
                ctx,
                id,
                from_value(opened.envelope.params)?,
                crate::now(),
            )?)?;
        }
        (Action::RequestSync, _) if a.holder == HolderKind::Agent => {
            result = serde_json::to_value(crate::inbox::pending(
                ctx,
                id,
                from_value(opened.envelope.params)?,
                crate::now(),
            )?)?;
        }
        (Action::RequestDecide, _) if a.holder == HolderKind::Agent => {
            crate::inbox::deny_from_target(ctx, &opened)?;
        }
        (Action::MetaSet, Role::A | Role::X) => {
            let p: MetaSetParams = from_value(opened.envelope.params)?;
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
            if let Some(loc) = p.location {
                if loc.auto {
                    d.meta.location = None;
                } else {
                    let label = loc.label.trim();
                    ensure!(
                        (1..=80).contains(&label.chars().count())
                            && (-90_000..=90_000).contains(&loc.lat_milli)
                            && (-180_000..=180_000).contains(&loc.lon_milli),
                        Fault(ErrorCode::Invalid)
                    );
                    d.meta.location = Some(GeoHint {
                        label: label.to_string(),
                        lat_milli: loc.lat_milli,
                        lon_milli: loc.lon_milli,
                        auto: false,
                    });
                }
            }
            if let Some(prefer) = p.prefer_desk {
                ensure!(
                    d.main() && d.badge.role != Role::S,
                    Fault(ErrorCode::Invalid)
                );
                d.prefer_desk = prefer;
            }
            d.save(ctx)?;
            ctx.event(hive_proto::ui::UiEvent::Device {
                device: Box::new(crate::lights::view(&d, crate::road::generation(ctx.db)?)),
            });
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
            Ticket::Agent(from_value::<InviteRegisterParams>(opened.envelope.params)?.invite),
        )?,
        (Action::WebInvite, Role::A) => {
            enroll::register(
                ctx,
                &a,
                Ticket::Web(from_value::<WebInviteParams>(opened.envelope.params)?.invite),
            )?;
            result = serde_json::to_value(WebInviteResult {
                entry_url: ctx.app.config.entry_url()?.to_string(),
            })?;
        }
        (Action::WebUnban, Role::A) => {
            web_auth::unban(ctx, Some(id), from_value(opened.envelope.params)?)?
        }
        // Root is not a DeviceId. An owner agent can carry a root-signed envelope
        // inside its ordinary, replay-checked letter. Only the params differ.
        (Action::WebUnban, Role::X) if a.holder == HolderKind::Agent => {
            let e = opened.envelope;
            let signed: Signed<Envelope> = from_value(e.params)?;
            let root = verify_by(&signed, &ctx.app.config.root_pubkey)?;
            ensure!(
                root.v == e.v
                    && root.id == e.id
                    && root.from == *id
                    && root.to == e.to
                    && root.action == e.action
                    && root.issued_at == e.issued_at
                    && root.expires_at == e.expires_at
                    && root.body_sha256.is_none()
                    && root.grant.is_none()
            );
            web_auth::unban(ctx, None, from_value(root.params)?)?;
        }
        (Action::RolloutStart, Role::A) => {
            outcome = rollout::start(ctx, &a, from_value(opened.envelope.params)?)?
        }
        (Action::RelayFallback, Role::A | Role::X) => fallback::tick(
            ctx,
            Some((
                id,
                from_value::<RelayFallbackParams>(opened.envelope.params)?.mode,
            )),
        )?,
        (Action::RelayNodes, Role::A | Role::X) => {
            relay_nodes::replace(
                ctx,
                id,
                from_value::<RelayNodesParams>(opened.envelope.params)?,
            )?;
        }
        (Action::RoadRekey, Role::A | Role::X) => {
            outcome = rekey::request(ctx, id, from_value(opened.envelope.params)?, Some(&env_id))?;
        }
        (Action::PhoneRemove, Role::A | Role::X) => {
            phone::remove(ctx, id, from_value(opened.envelope.params)?)?
        }
        (Action::HeldRelease, Role::X) => {
            outcome = holds::release(ctx, id, from_value(opened.envelope.params)?)?
        }
        _ => bail!(Fault(ErrorCode::Forbidden)),
    }
    let mut error = None;
    match outcome {
        Outcome::Applied => (),
        Outcome::Held(id) => result = serde_json::json!({"held_id": id}),
        Outcome::Incompatible(ids) => {
            error = Some(ErrorBody {
                code: ErrorCode::Conflict,
                message: format!("Upgrade these devices before switching: {}", ids.join(", ")),
            });
        }
        Outcome::Conflict(message) => {
            error = Some(ErrorBody {
                code: ErrorCode::Conflict,
                message,
            });
        }
    }
    Ok(DeskReply {
        in_reply_to: env_id,
        ok: error.is_none(),
        error,
        result,
    })
}
