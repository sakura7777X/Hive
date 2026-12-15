//! Sending letters to other devices: over the road when possible, through the desk
//! otherwise. Replies are verified against the target's key from the roster.

use std::net::IpAddr;
use std::time::Duration;

use hive_proto::envelope::{Action, ErrorCode, Letter, Reply};
use hive_proto::exec::{ExecParams, ExecResultParams};
use hive_proto::grant::Grant;
use hive_proto::ids::{DeviceId, Recipient};
use hive_proto::keys::PublicKey;
use hive_proto::signed::Signed;
use serde::Serialize;

use crate::agent::Agent;
use crate::desk::DeskAnswer;

/// Where a target can be reached.
pub struct Target {
    pub id: DeviceId,
    pub pubkey: PublicKey,
    pub ip: Option<IpAddr>,
    pub port: u16,
}

pub fn target(agent: &Agent, id: &DeviceId) -> anyhow::Result<Target> {
    let p = agent
        .directory
        .get(id)
        .ok_or_else(|| anyhow::anyhow!("unknown device {id}"))?;
    anyhow::ensure!(!p.revoked, "{id} has been revoked");
    Ok(Target {
        id: p.device_id,
        pubkey: p.pubkey,
        ip: p
            .ipv4
            .as_deref()
            .and_then(|s| s.split('/').next())
            .and_then(|s| s.parse().ok()),
        port: p.peer_port,
    })
}

/// Build and sign a letter from this device.
pub fn build<P: Serialize>(
    agent: &Agent,
    to: Recipient,
    action: Action,
    params: &P,
    ttl: i64,
    grant: Option<Signed<Grant>>,
    body_sha256: Option<String>,
) -> anyhow::Result<Letter> {
    let id = agent
        .identity()
        .ok_or_else(|| anyhow::anyhow!("not set up"))?;
    let b = id
        .letters()
        .ok_or_else(|| anyhow::anyhow!("this device has no badge yet"))?;
    Ok(b.letter(to, action, params, crate::now(), ttl, grant, body_sha256))
}

/// A grant we hold from `to` covering `cap`, if any.
pub fn grant_for(
    agent: &Agent,
    to: &DeviceId,
    cap: hive_proto::policy::Capability,
) -> Option<Signed<Grant>> {
    let me = agent.identity()?.device_id;
    agent.grants.held_for(&me, to, cap, crate::now())
}

fn road_up(agent: &Agent, t: &Target) -> Option<IpAddr> {
    if agent.road.is_stopped() {
        return None;
    }
    t.ip
}

/// Send a plain letter and wait for the verified reply (road first, desk second).
pub async fn send(agent: &Agent, t: &Target, letter: Letter) -> anyhow::Result<Reply> {
    let letter_id = letter.envelope.decode_unverified()?.id;
    if let (Some(ip), Some(pc)) = (road_up(agent, t), agent.peers()) {
        match pc.letter(ip, t.port, &letter).await {
            Ok(r) => return Ok(hive_crypto::verify_reply(&r, &t.pubkey, &letter_id)?),
            Err(e) if crate::peer_client::PeerClient::answered(&e) => return Err(e),
            Err(e) => tracing::info!("road to {} failed ({e}); trying the front desk", t.id),
        }
    }
    match agent
        .desk
        .letter(letter, None, Duration::from_secs(45))
        .await?
    {
        DeskAnswer::Reply { reply, .. } => {
            Ok(hive_crypto::verify_reply(&reply, &t.pubkey, &letter_id)?)
        }
        DeskAnswer::Desk(d) => anyhow::bail!(
            "front desk: {}",
            d.error
                .map(|e| e.message)
                .unwrap_or_else(|| "no answer".into())
        ),
    }
}

/// Submit once. If the live reply is lost, only query the original job; never
/// send another execution instruction or use the old envelope for a lookup.
pub(crate) async fn relay_exec(
    agent: &Agent,
    t: &Target,
    letter: Letter,
    params: &ExecParams,
) -> anyhow::Result<Reply> {
    anyhow::ensure!(agent.desk.is_connected(), "front desk unreachable");
    let e = letter.envelope.decode_unverified()?;
    let query = ExecResultParams { exec_id: e.id };
    let remaining = (e.expires_at - crate::now()).max(0) as u64;
    let budget = Duration::from_secs(remaining.saturating_add(params.reply_window_secs()));
    let start = tokio::time::Instant::now();
    let signed = match agent
        .desk
        .letter(letter, None, Duration::from_secs(45))
        .await
    {
        Ok(DeskAnswer::Reply { reply, .. }) => reply,
        Ok(DeskAnswer::Desk(d)) => return Err(relay_exec_refused(d)),
        Err(_) => loop {
            anyhow::ensure!(start.elapsed() < budget, "command result timed out");
            if agent.desk.is_connected()
                && let Ok(d) = to_desk(agent, Action::ExecResult, &query).await
            {
                anyhow::ensure!(d.ok, "command result unavailable");
                if !d.result.is_null() {
                    break serde_json::from_value(d.result)?;
                }
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        },
    };
    let r = hive_crypto::verify_reply(&signed, &t.pubkey, &query.exec_id)?;
    anyhow::ensure!(
        r.v == hive_proto::PROTO_VERSION && r.from == t.id && r.to == e.from,
        "mismatched command reply"
    );
    Ok(r)
}

/// Letters to the desk itself (`to: "server"`).
pub async fn to_desk<P: Serialize>(
    agent: &Agent,
    action: Action,
    params: &P,
) -> anyhow::Result<hive_proto::envelope::DeskReply> {
    let letter = build(agent, Recipient::Server, action, params, 120, None, None)?;
    let nonce = letter.envelope.decode_unverified()?.id;
    match agent
        .desk
        .letter(letter, None, Duration::from_secs(30))
        .await?
    {
        DeskAnswer::Desk(d) if d.in_reply_to == nonce => Ok(d),
        DeskAnswer::Desk(_) => anyhow::bail!("mismatched desk reply"),
        DeskAnswer::Reply { .. } => anyhow::bail!("unexpected device reply from the desk"),
    }
}

/// Turn a reply into `Ok(result)` or an error with the remote message.
pub fn into_result(r: Reply) -> anyhow::Result<serde_json::Value> {
    if r.ok {
        Ok(r.result)
    } else {
        Err(r
            .error
            .unwrap_or_else(|| crate::dispatch::err(ErrorCode::Internal, "failed"))
            .into())
    }
}

fn relay_exec_refused(d: hive_proto::envelope::DeskReply) -> anyhow::Error {
    match d.error {
        Some(err) => crate::dispatch::err(err.code, "command submission refused").into(),
        None => anyhow::anyhow!("command submission refused"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hive_proto::envelope::{DeskReply, ErrorBody};

    #[test]
    fn relay_exec_refusal_keeps_typed_code_without_echoing_desk_message() {
        let reply = DeskReply {
            in_reply_to: hive_crypto::new_nonce(),
            ok: false,
            error: Some(ErrorBody {
                code: ErrorCode::NeedsGrant,
                message: "desk internal detail".into(),
            }),
            result: serde_json::Value::Null,
        };
        let err = relay_exec_refused(reply);
        let typed = err
            .downcast_ref::<ErrorBody>()
            .expect("error should retain typed ErrorBody");
        assert_eq!(typed.code, ErrorCode::NeedsGrant);
        assert_eq!(typed.message, "command submission refused");
        assert!(!err.to_string().contains("desk internal detail"));

        let untyped = relay_exec_refused(DeskReply {
            in_reply_to: hive_crypto::new_nonce(),
            ok: false,
            error: None,
            result: serde_json::Value::Null,
        });
        assert!(untyped.downcast_ref::<ErrorBody>().is_none());
        assert_eq!(untyped.to_string(), "command submission refused");
    }

    #[tokio::test]
    async fn send_does_not_fallback_on_typed_peer_error_and_falls_back_otherwise() {
        use crate::peer_client::fallback_test_harness::{FakePeerMode, FallbackHarness};

        let h = FallbackHarness::new().await;

        // 1) Typed 403 -> final answer, 0 desk calls.
        h.set_mode(FakePeerMode::Typed403);
        let t = target(&h.sender, &h.peer_id).unwrap();
        let letter = build(
            &h.sender,
            Recipient::Device(h.peer_id.clone()),
            Action::StatusGet,
            &serde_json::json!({}),
            120,
            None,
            None,
        )
        .unwrap();
        let err = send(&h.sender, &t, letter).await.unwrap_err();
        assert_eq!(
            err.downcast_ref::<ErrorBody>()
                .expect("typed error expected")
                .code,
            ErrorCode::Forbidden
        );
        assert_eq!(h.peer_calls(), 1);
        assert_eq!(h.desk_calls(), 0);

        // 2) Typed 503 -> final answer, 0 desk calls.
        h.set_mode(FakePeerMode::Typed503);
        let t = target(&h.sender, &h.peer_id).unwrap();
        let letter = build(
            &h.sender,
            Recipient::Device(h.peer_id.clone()),
            Action::StatusGet,
            &serde_json::json!({}),
            120,
            None,
            None,
        )
        .unwrap();
        let err = send(&h.sender, &t, letter).await.unwrap_err();
        assert_eq!(
            err.downcast_ref::<ErrorBody>()
                .expect("typed error expected")
                .code,
            ErrorCode::Unavailable
        );
        assert_eq!(h.peer_calls(), 1);
        assert_eq!(h.desk_calls(), 0);

        // 3) Plain-text 502 -> falls back to desk once and returns desk reply.
        h.set_mode(FakePeerMode::Plain502);
        let t = target(&h.sender, &h.peer_id).unwrap();
        let letter = build(
            &h.sender,
            Recipient::Device(h.peer_id.clone()),
            Action::StatusGet,
            &serde_json::json!({}),
            120,
            None,
            None,
        )
        .unwrap();
        let reply = send(&h.sender, &t, letter).await.unwrap();
        assert!(reply.ok);
        assert_eq!(reply.result, serde_json::json!({"via": "desk"}));
        assert_eq!(h.peer_calls(), 1);
        assert_eq!(h.desk_calls(), 1);

        // 4) Connection failure -> falls back to desk once and returns desk reply.
        h.set_mode(FakePeerMode::ConnectionFailed);
        let t = target(&h.sender, &h.peer_id).unwrap();
        let letter = build(
            &h.sender,
            Recipient::Device(h.peer_id.clone()),
            Action::StatusGet,
            &serde_json::json!({}),
            120,
            None,
            None,
        )
        .unwrap();
        let reply = send(&h.sender, &t, letter).await.unwrap();
        assert!(reply.ok);
        assert_eq!(reply.result, serde_json::json!({"via": "desk"}));
        assert_eq!(h.peer_calls(), 0);
        assert_eq!(h.desk_calls(), 1);
    }
}
