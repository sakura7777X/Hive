//! Joining Hive (decision D-01): invite codes from an A, badge codes from the owner's root
//! tool, and private-line codes from a B.

use std::sync::Arc;
use std::time::Duration;

use hive_crypto::{RevocationSet, verify_by, verify_chain};
use hive_proto::badge::BadgeChain;
use hive_proto::envelope::{ErrorBody, ErrorCode};
use hive_proto::ids::{DeviceId, Nonce, Platform, Role};
use hive_proto::invite::{
    APPOINT_REQUEST_PREFIX, AppointRequest, BADGE_CODE_PREFIX, BadgeCode, C_INVITE_CODE_PREFIX,
    CInviteCode, EnrollRequest, EnrollState, INVITE_CODE_PREFIX, Invite, InviteCode,
};
use hive_proto::signed::{decode_code, encode_code};
use hive_proto::ui::{EnrollFailReason, EnrollFailed, LocalEnrollBody, LocalStatus};
use hive_proto::ws::PeerEntry;
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;

use crate::agent::{AGENT_VERSION, Agent};
use crate::identity::{Identity, ManagerLink, Pending};

#[derive(Debug, PartialEq, Eq)]
pub enum EnrollOutcome {
    /// Badge installed; the device is a member now.
    Done,
    /// Waiting for the issuer (A's machine may be asleep; it signs automatically on wake).
    Pending,
}

/// Only a refused loopback connection permits offline provisioning. Never replay a
/// one-use invite after a timeout, API error or ambiguous response.
pub async fn standalone(
    cfg: crate::config::AgentConfig,
    code: String,
) -> anyhow::Result<(EnrollOutcome, bool)> {
    let addr = (std::net::Ipv4Addr::LOCALHOST, cfg.local_port);
    match tokio::net::TcpStream::connect(addr).await {
        Ok(io) => {
            let token = std::fs::read_to_string(crate::paths::Paths::resolve(&cfg).local_token())?;
            let outcome = live(io, token.trim(), code).await.map_err(|_| {
                anyhow::anyhow!("the running service could not complete enrollment")
            })?;
            Ok((outcome, true))
        }
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
            let agent = Agent::open(cfg)?;
            let result = enroll(&agent, &code)
                .await
                .map_err(|_| anyhow::anyhow!("offline enrollment failed"))?;
            Ok((result, false))
        }
        Err(e) => Err(e.into()),
    }
}

pub(crate) async fn live(
    io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    token: &str,
    code: String,
) -> anyhow::Result<EnrollOutcome> {
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    tokio::spawn(connection);
    let req = http::Request::post("/ui/v1/local/enroll")
        .header(http::header::HOST, "127.0.0.1")
        .header(http::header::CONTENT_TYPE, "application/json")
        .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Full::new(bytes::Bytes::from(serde_json::to_vec(
            &LocalEnrollBody { code },
        )?)))?;
    let resp = sender.send_request(req).await?;
    anyhow::ensure!(resp.status().is_success(), "enrollment rejected");
    let bytes = Limited::new(resp.into_body(), 2 << 20)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("invalid service response"))?
        .to_bytes();
    let status: LocalStatus = serde_json::from_slice(&bytes)?;
    Ok(if status.enrolled {
        EnrollOutcome::Done
    } else {
        EnrollOutcome::Pending
    })
}

fn refuse_if_set_up(agent: &Agent) -> anyhow::Result<()> {
    if agent.identity().is_some_and(|i| i.is_ready()) {
        anyhow::bail!("this device already has a badge; uninstall/reset it first");
    }
    Ok(())
}

/// Accept any of the three code kinds.
pub async fn enroll(agent: &Arc<Agent>, code: &str) -> anyhow::Result<EnrollOutcome> {
    let code = code.trim();
    if code.starts_with(&format!("{C_INVITE_CODE_PREFIX}-")) {
        line_invite(agent, decode_code(C_INVITE_CODE_PREFIX, code)?).await
    } else if code.starts_with(&format!("{BADGE_CODE_PREFIX}-")) {
        install_badge_code(agent, decode_code(BADGE_CODE_PREFIX, code)?).await
    } else if code.starts_with(&format!("{INVITE_CODE_PREFIX}-")) {
        main_invite(agent, decode_code(INVITE_CODE_PREFIX, code)?).await
    } else {
        anyhow::bail!("this is not a Hive invite code")
    }
}

fn http() -> anyhow::Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?)
}

/// Main network: verify the invite, make keys, ask the desk, then wait for the badge.
async fn main_invite(agent: &Arc<Agent>, code: InviteCode) -> anyhow::Result<EnrollOutcome> {
    refuse_if_set_up(agent)?;
    let now = crate::now();
    let issuer = verify_chain(&code.issuer_chain, &code.root, now, &RevocationSet::new())?;
    anyhow::ensure!(
        issuer.role() == Role::A,
        "the invite was not issued by a chief agent"
    );
    let invite: Invite = verify_by(&code.invite, issuer.pubkey())?;
    anyhow::ensure!(invite.expires_at >= now, "the invite has expired");
    anyhow::ensure!(
        matches!(invite.role, Role::X | Role::B | Role::D | Role::S),
        "unsupported role in invite"
    );

    let mut id = Identity::create(&agent.paths, invite.device_id.clone(), invite.name.clone())?;
    id.root = Some(code.root.clone());
    id.server = Some(code.server.trim_end_matches('/').to_string());
    let proof = hive_crypto::proofs::enroll_proof(
        &code.secret,
        &invite.id,
        &id.key.public(),
        &id.enc.public(),
    )
    .ok_or_else(|| anyhow::anyhow!("damaged invite code"))?;
    let req = EnrollRequest {
        v: hive_proto::PROTO_VERSION,
        invite_id: invite.id.clone(),
        device_id: invite.device_id.clone(),
        pubkey: id.key.public(),
        enc_pubkey: id.enc.public(),
        proof: proof.clone(),
        hostname: crate::heartbeat::hostname(),
        platform: Platform::current(),
        agent_version: AGENT_VERSION.into(),
    };
    let url = format!("{}/api/v1/enroll", id.server.as_deref().unwrap_or_default());
    let resp = http()?.post(&url).json(&req).send().await?;
    anyhow::ensure!(
        resp.status().is_success(),
        "front desk refused the enrollment: {}",
        resp.status()
    );
    id.pending = Some(Pending::Main {
        invite_id: invite.id,
        proof,
        since: now,
    });
    // An answer about an earlier code may have installed a badge while this one was sent.
    install_unless_joined(agent, id)?;
    poll_pending(agent, Some(Duration::from_secs(20))).await
}

/// Poll the desk for a pending main enrollment. `limit = None` polls forever (daemon).
///
/// The poll belongs to the request waiting when it starts: once a newer code (or another
/// poll's answer) has replaced it, it stops and reports where things stand instead.
pub async fn poll_pending(
    agent: &Arc<Agent>,
    limit: Option<Duration>,
) -> anyhow::Result<EnrollOutcome> {
    let started = tokio::time::Instant::now();
    let mut wait = 2u64;
    let Some(id) = agent.identity() else {
        anyhow::bail!("not set up")
    };
    let Some(Pending::Main {
        invite_id, proof, ..
    }) = id.pending.clone()
    else {
        return settled(&id);
    };
    let server = id.server.clone().unwrap_or_default();
    // proof is base64url: safe in a query string as-is
    let url = format!("{server}/api/v1/enroll/{invite_id}?proof={proof}");
    loop {
        let id = agent
            .identity()
            .ok_or_else(|| anyhow::anyhow!("not set up"))?;
        if !waiting_for(&id, &invite_id) {
            return settled(&id);
        }
        match http()?.get(&url).send().await {
            Ok(r) if r.status().is_success() => match r.json::<EnrollState>().await {
                Ok(EnrollState::Issued { chain, assignments }) => {
                    return finish_main(agent, &invite_id, chain, assignments).await;
                }
                Ok(EnrollState::Rejected { reason }) => {
                    tracing::info!("enrollment rejected: {reason}");
                    return end_enrollment(agent, &invite_id, EnrollFailReason::Rejected);
                }
                Ok(EnrollState::Expired) => {
                    return end_enrollment(agent, &invite_id, EnrollFailReason::Expired);
                }
                Ok(EnrollState::Pending) => {}
                Err(e) => tracing::warn!("odd answer from the desk: {e}"),
            },
            Ok(r) => tracing::info!("desk answered {} while waiting for the badge", r.status()),
            Err(_) => tracing::info!("desk unreachable while waiting for the badge"),
        }
        if limit.is_some_and(|l| started.elapsed() >= l) {
            // An answer another poll saved meanwhile counts; otherwise it is still waiting.
            let id = agent
                .identity()
                .ok_or_else(|| anyhow::anyhow!("not set up"))?;
            return if waiting_for(&id, &invite_id) {
                Ok(EnrollOutcome::Pending)
            } else {
                settled(&id)
            };
        }
        tokio::time::sleep(Duration::from_secs(wait)).await;
        wait = (wait * 2).min(60);
    }
}

/// Install a new request (a code, an appointment), saved, unless the device joined while it
/// was being prepared (an answer about an earlier code installed a badge).
fn install_unless_joined(agent: &Agent, id: Identity) -> anyhow::Result<()> {
    anyhow::ensure!(
        agent.update_identity(|cur| (!cur.is_some_and(Identity::is_ready)).then_some(id))?,
        "this device already has a badge; uninstall/reset it first"
    );
    Ok(())
}

fn waiting_for(id: &Identity, invite_id: &Nonce) -> bool {
    matches!(&id.pending,
        Some(Pending::Main { invite_id: i, .. } | Pending::Line { invite_id: i, .. }) if i == invite_id)
}

/// Where an enrollment stands for a poll that is no longer the one waiting: joined, ended
/// (the answer another poll saved), or still waiting on a newer code.
fn settled(id: &Identity) -> anyhow::Result<EnrollOutcome> {
    if id.is_ready() {
        return Ok(EnrollOutcome::Done);
    }
    match (&id.pending, &id.enroll_failed) {
        (None, Some(f)) => Err(failure(f.reason)),
        _ => Ok(EnrollOutcome::Pending),
    }
}

fn failure(reason: EnrollFailReason) -> anyhow::Error {
    match reason {
        EnrollFailReason::Rejected => anyhow::anyhow!("the enrollment was rejected"),
        EnrollFailReason::Expired => anyhow::anyhow!("the invite expired before it was approved"),
    }
}

/// The desk ended this enrollment for good: stop waiting and keep why, so the join screen
/// can say so instead of waiting forever. A newer code that replaced it is left alone.
fn end_enrollment(
    agent: &Agent,
    invite_id: &Nonce,
    reason: EnrollFailReason,
) -> anyhow::Result<EnrollOutcome> {
    agent.update_identity(|cur| {
        let mut next = cur.filter(|c| waiting_for(c, invite_id))?.clone();
        next.pending = None;
        next.enroll_failed = Some(EnrollFailed {
            reason,
            at: crate::now(),
        });
        Some(next)
    })?;
    let id = agent
        .identity()
        .ok_or_else(|| anyhow::anyhow!("not set up"))?;
    settled(&id)
}

/// Install the badge (main network, or a C's line with no `assignments`), but only while
/// this request is still the one waiting: a late answer about a replaced code must not
/// overwrite the newer one.
async fn finish_main(
    agent: &Arc<Agent>,
    invite_id: &Nonce,
    chain: BadgeChain,
    assignments: Vec<hive_proto::net::NetworkAssignment>,
) -> anyhow::Result<EnrollOutcome> {
    let set = agent
        .revocations
        .read()
        .map(|s| s.clone())
        .unwrap_or_default();
    let mut refused = None;
    let installed = agent.update_identity(|cur| {
        let mut next = cur.filter(|c| waiting_for(c, invite_id))?.clone();
        match next.install_chain(chain, &set, crate::now()) {
            Ok(()) => Some(next),
            Err(e) => {
                refused = Some(e);
                None
            }
        }
    })?;
    if let Some(e) = refused {
        return Err(e);
    }
    let id = agent
        .identity()
        .ok_or_else(|| anyhow::anyhow!("not set up"))?;
    if !installed {
        return settled(&id);
    }
    let device = id.device_id.clone();
    agent.audit.record(
        hive_proto::audit::AuditKind::Enroll,
        Some(&device),
        Some(&device),
        "joined the network",
        serde_json::Value::Null,
    );
    if !assignments.is_empty() {
        agent.road.apply(device.as_str(), assignments).await?;
    }
    Ok(EnrollOutcome::Done)
}

/// A machine that wants to become a chief agent prints this; the owner signs it with the root.
pub fn appoint_request(agent: &Arc<Agent>, name: &str) -> anyhow::Result<String> {
    refuse_if_set_up(agent)?;
    let id = match agent.identity() {
        Some(i) => i,
        None => Identity::create(
            &agent.paths,
            hive_crypto::rand::device_id_from_hint(name),
            name.to_string(),
        )?,
    };
    let req = AppointRequest {
        v: hive_proto::PROTO_VERSION,
        device_id: id.device_id.clone(),
        name: name.to_string(),
        pubkey: id.key.public(),
        enc_pubkey: id.enc.public(),
        hostname: crate::heartbeat::hostname(),
        created_at: crate::now(),
    };
    let mut id = id;
    id.pending = Some(Pending::Appoint {
        since: crate::now(),
    });
    id.enroll_failed = None;
    install_unless_joined(agent, id)?;
    Ok(encode_code(APPOINT_REQUEST_PREFIX, &req))
}

/// Install a finished badge (from the owner's root tool).
async fn install_badge_code(agent: &Arc<Agent>, code: BadgeCode) -> anyhow::Result<EnrollOutcome> {
    let mut id = agent
        .identity()
        .or_else(|| {
            Identity::load(&agent.paths)
                .ok()
                .flatten()
                .filter(|id| matches!(id.pending, Some(Pending::Appoint { .. })))
        })
        .ok_or_else(|| anyhow::anyhow!("run `hive-agent appoint-request` on this machine first"))?;
    id.root = Some(code.root.clone());
    id.server = Some(code.server.trim_end_matches('/').to_string());
    let set = agent
        .revocations
        .read()
        .map(|s| s.clone())
        .unwrap_or_default();
    id.install_chain(code.chain, &set, crate::now())?;
    agent.set_identity(id);
    Ok(EnrollOutcome::Done)
}

/// A C joins its B's private line and asks the B directly (D-12: never the desk).
async fn line_invite(agent: &Arc<Agent>, code: CInviteCode) -> anyhow::Result<EnrollOutcome> {
    refuse_if_set_up(agent)?;
    let now = crate::now();
    anyhow::ensure!(code.expires_at >= now, "this code has expired");
    let b = verify_chain(&code.b_chain, &code.root, now, &RevocationSet::new())?;
    anyhow::ensure!(
        b.role() == Role::B,
        "the code did not come from a managing device"
    );
    anyhow::ensure!(
        matches!(&code.line.kind, hive_proto::net::NetKind::CLine { b: manager, c }
            if manager == b.device_id() && c == &code.device_id && c != manager)
            && !code.line.secure_mode
            && matches!(code.line.auth, hive_proto::net::RoadAuth::Secret { .. }),
        "invalid private line; ask the managing device for a new code"
    );

    let mut id = Identity::create(&agent.paths, code.device_id.clone(), code.name.clone())?;
    id.root = Some(code.root.clone());
    id.server = None;
    id.manager_link = Some(ManagerLink {
        b: b.device_id().clone(),
        b_pubkey: b.pubkey().clone(),
        b_ip: code.b_line_ip.clone(),
        b_port: code.b_peer_port,
    });
    let proof = hive_crypto::proofs::enroll_proof(
        &code.secret,
        &code.invite_id,
        &id.key.public(),
        &id.enc.public(),
    )
    .ok_or_else(|| anyhow::anyhow!("damaged code"))?;
    id.pending = Some(Pending::Line {
        invite_id: code.invite_id.clone(),
        proof,
        since: now,
    });
    let device = id.device_id.clone();
    install_unless_joined(agent, id)?;
    pin_manager(agent);
    agent
        .road
        .apply(device.as_str(), vec![code.line.clone()])
        .await?;
    // The line may take a while to come up (hole punching / relay). After these 5 minutes
    // the daemon keeps asking in the background (`resume`), so a C whose B was asleep or
    // unreachable still joins once it answers.
    ask_manager(agent, Some(60)).await
}

/// The request a waiting C sends its B, rebuilt from what the identity keeps (so it
/// survives restarts): B's line address, the invite and its proof.
fn line_request(id: &Identity) -> Option<(std::net::IpAddr, u16, Nonce, EnrollRequest)> {
    let Some(Pending::Line {
        invite_id, proof, ..
    }) = &id.pending
    else {
        return None;
    };
    let link = id.manager_link.as_ref()?;
    let req = EnrollRequest {
        v: hive_proto::PROTO_VERSION,
        invite_id: invite_id.clone(),
        device_id: id.device_id.clone(),
        pubkey: id.key.public(),
        enc_pubkey: id.enc.public(),
        proof: proof.clone(),
        hostname: crate::heartbeat::hostname(),
        platform: Platform::current(),
        agent_version: AGENT_VERSION.into(),
    };
    Some((link.b_ip.parse().ok()?, link.b_port, invite_id.clone(), req))
}

enum LineAnswer {
    Badge(BadgeChain),
    /// B said no for good (unknown, used or expired code, removed line).
    Ended(EnrollFailReason),
    /// No answer, or B is starting / busy: ask again later.
    Later(anyhow::Error),
}

fn line_answer(answer: anyhow::Result<BadgeChain>) -> LineAnswer {
    match answer {
        Ok(chain) => LineAnswer::Badge(chain),
        Err(e) => match e.downcast_ref::<ErrorBody>().map(|b| b.code) {
            None | Some(ErrorCode::Unavailable | ErrorCode::Busy | ErrorCode::Timeout) => {
                LineAnswer::Later(e)
            }
            Some(ErrorCode::Expired) => LineAnswer::Ended(EnrollFailReason::Expired),
            Some(_) => LineAnswer::Ended(EnrollFailReason::Rejected),
        },
    }
}

/// A C asks its B for the badge until B gives a definite answer: `rounds` tries 5 s apart
/// (the foreground enroll), or for as long as it takes with a growing pause (the daemon).
/// Stops by itself when this request is no longer the one waiting (joined, replaced).
async fn ask_manager(agent: &Arc<Agent>, rounds: Option<u32>) -> anyhow::Result<EnrollOutcome> {
    let mut pause = Duration::from_secs(5);
    let mut last = None;
    let mut tries = 0;
    loop {
        let id = agent
            .identity()
            .ok_or_else(|| anyhow::anyhow!("not set up"))?;
        let Some((ip, port, invite_id, req)) = line_request(&id) else {
            return settled(&id);
        };
        if let Some(pc) = agent.peers() {
            let answer = pc
                .line_post::<_, BadgeChain>(ip, port, "/peer/v1/line/enroll", &req)
                .await;
            match line_answer(answer) {
                LineAnswer::Badge(chain) => {
                    return finish_main(agent, &invite_id, chain, vec![]).await;
                }
                LineAnswer::Ended(reason) => return end_enrollment(agent, &invite_id, reason),
                LineAnswer::Later(e) => last = Some(e),
            }
        }
        tries += 1;
        if rounds.is_some_and(|r| tries >= r) {
            return Err(last.unwrap_or_else(|| {
                anyhow::anyhow!(
                    "could not reach the managing device; still trying in the background"
                )
            }));
        }
        tokio::time::sleep(pause).await;
        if rounds.is_none() {
            pause = (pause * 2).min(Duration::from_secs(60));
        }
    }
}

/// C: pin our B's key at its line address (so TLS to it is checked).
pub fn pin_manager(agent: &Agent) {
    let Some(id) = agent.identity() else { return };
    let Some(link) = id.manager_link else { return };
    // The name B told us at the last sync (its id until then).
    let name = agent
        .store
        .kv_get("manager_name")
        .ok()
        .flatten()
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| link.b.to_string());
    agent.directory.set_lines(vec![PeerEntry {
        device_id: link.b.clone(),
        role: Role::B,
        manager: None,
        name,
        pubkey: link.b_pubkey,
        enc_pubkey: None,
        ipv4: Some(link.b_ip),
        peer_port: link.b_port,
        revoked: false,
    }]);
}

/// Resume an unfinished main enrollment in the background (daemon start).
pub async fn resume(agent: Arc<Agent>) {
    let result = match agent.identity().and_then(|i| i.pending) {
        Some(Pending::Main { .. }) => poll_pending(&agent, None).await,
        // A C keeps asking its B (review: before, an interrupted line enrollment waited
        // forever and needed a new code).
        Some(Pending::Line { .. }) => ask_manager(&agent, None).await,
        _ => return,
    };
    if let Err(e) = result {
        tracing::warn!("enrollment: {e}");
    }
}

/// Used by tests and the root tool: make a device id from a name.
pub fn id_from_name(name: &str) -> DeviceId {
    hive_crypto::rand::device_id_from_hint(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(code: ErrorCode) -> anyhow::Result<BadgeChain> {
        Err(ErrorBody {
            code,
            message: String::new(),
        }
        .into())
    }

    #[test]
    fn only_a_definite_answer_from_b_ends_a_c_enrollment() {
        assert!(matches!(
            line_answer(Ok(BadgeChain(vec![]))),
            LineAnswer::Badge(_)
        ));
        for later in [
            Err(anyhow::anyhow!("connection refused")),
            refused(ErrorCode::Unavailable),
            refused(ErrorCode::Busy),
            refused(ErrorCode::Timeout),
        ] {
            assert!(matches!(line_answer(later), LineAnswer::Later(_)));
        }
        assert!(matches!(
            line_answer(refused(ErrorCode::Expired)),
            LineAnswer::Ended(EnrollFailReason::Expired)
        ));
        assert!(matches!(
            line_answer(refused(ErrorCode::Forbidden)),
            LineAnswer::Ended(EnrollFailReason::Rejected)
        ));
    }

    #[test]
    fn a_waiting_c_can_rebuild_its_request_after_a_restart() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let paths = crate::paths::Paths::resolve(&crate::config::AgentConfig {
            state_dir: Some(dir.path().into()),
            ..Default::default()
        });
        paths.prepare().unwrap();
        let mut id = Identity::create(&paths, "child".parse().unwrap(), "child".into()).unwrap();
        assert!(line_request(&id).is_none());
        let invite = hive_crypto::new_nonce();
        id.manager_link = Some(ManagerLink {
            b: "manager".parse().unwrap(),
            b_pubkey: id.key.public(),
            b_ip: "10.89.4.1".into(),
            b_port: 7443,
        });
        id.pending = Some(Pending::Line {
            invite_id: invite.clone(),
            proof: "p".into(),
            since: 1,
        });
        let (ip, port, waiting, req) = line_request(&id).unwrap();
        assert_eq!(
            (ip.to_string(), port, &waiting),
            ("10.89.4.1".into(), 7443, &invite)
        );
        assert_eq!(
            (req.invite_id, req.device_id, req.pubkey, req.proof),
            (
                invite.clone(),
                id.device_id.clone(),
                id.key.public(),
                "p".into()
            )
        );
        assert!(waiting_for(&id, &invite));
    }
}
