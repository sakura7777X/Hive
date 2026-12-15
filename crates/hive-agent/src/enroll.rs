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

/// `hive-agent appoint-request`: made by the running service when there is one, the one
/// process that keeps the identity, so a separate process never saves over what the
/// service holds (review P-02). Without a service, made here.
pub async fn standalone_appoint(
    cfg: crate::config::AgentConfig,
    name: String,
) -> anyhow::Result<String> {
    let addr = (std::net::Ipv4Addr::LOCALHOST, cfg.local_port);
    match tokio::net::TcpStream::connect(addr).await {
        Ok(io) => {
            let token = std::fs::read_to_string(crate::paths::Paths::resolve(&cfg).local_token())?;
            let body = serde_json::to_vec(&serde_json::json!({ "name": name }))?;
            let answer = local_post(io, token.trim(), "/cli/v1/appoint-request", body)
                .await
                .map_err(|_| anyhow::anyhow!("the running service could not make the request"))?;
            let answer: serde_json::Value = serde_json::from_slice(&answer)?;
            answer["code"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| anyhow::anyhow!("invalid service response"))
        }
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
            appoint_request(&Agent::open(cfg)?, &name)
        }
        Err(e) => Err(e.into()),
    }
}

/// POST `body` (JSON) to the running service's local API and return the answer's body.
async fn local_post(
    io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    token: &str,
    path: &str,
    body: Vec<u8>,
) -> anyhow::Result<bytes::Bytes> {
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    tokio::spawn(connection);
    let req = http::Request::post(path)
        .header(http::header::HOST, "127.0.0.1")
        .header(http::header::CONTENT_TYPE, "application/json")
        .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Full::new(bytes::Bytes::from(body)))?;
    let resp = sender.send_request(req).await?;
    anyhow::ensure!(resp.status().is_success(), "request rejected");
    Ok(Limited::new(resp.into_body(), 2 << 20)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("invalid service response"))?
        .to_bytes())
}

pub(crate) async fn live(
    io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    token: &str,
    code: String,
) -> anyhow::Result<EnrollOutcome> {
    let body = serde_json::to_vec(&LocalEnrollBody { code })?;
    let bytes = local_post(io, token, "/ui/v1/local/enroll", body)
        .await
        .map_err(|e| e.context("enrollment rejected"))?;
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
        line_invite(agent, whole(C_INVITE_CODE_PREFIX, code)?).await
    } else if code.starts_with(&format!("{BADGE_CODE_PREFIX}-")) {
        install_badge_code(agent, whole(BADGE_CODE_PREFIX, code)?).await
    } else if code.starts_with(&format!("{INVITE_CODE_PREFIX}-")) {
        main_invite(agent, whole(INVITE_CODE_PREFIX, code)?).await
    } else {
        Err(invalid("this is not a Hive invite code"))
    }
}

/// A code that lost a piece while it was copied is the caller's mistake, not an unreachable
/// desk, so it gets its own answer (422, not 502).
fn whole<T: serde::de::DeserializeOwned>(prefix: &str, code: &str) -> anyhow::Result<T> {
    decode_code(prefix, code).map_err(|_| invalid("damaged invite code: copy all of it again"))
}

fn invalid(message: &str) -> anyhow::Error {
    ErrorBody {
        code: ErrorCode::Invalid,
        message: message.into(),
    }
    .into()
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
    let lapsed = chain
        .leaf()
        .and_then(|b| b.decode_unverified().ok())
        .is_some_and(|b| b.valid_until < crate::now());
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
        // A badge dated in the future (this clock is behind) installs once the clock is
        // right: keep waiting. Anything else will never install: end it and say why, so
        // nothing is left waiting with no one asking (review R-05). Never loosen the check.
        if matches!(
            e.downcast_ref::<hive_crypto::CryptoError>(),
            Some(hive_crypto::CryptoError::NotYetValid)
        ) {
            return Err(e.context("the badge is not valid yet; check this device's clock"));
        }
        tracing::warn!("the issued badge cannot be installed: {e}");
        let reason = if lapsed {
            EnrollFailReason::Expired
        } else {
            EnrollFailReason::Rejected
        };
        return end_enrollment(agent, invite_id, reason);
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
    // A chief agent has no B, and its root and desk come with the appointment code: what
    // an earlier request left must not travel along (reviews P-03, Q-02).
    id.manager_link = None;
    id.root = None;
    id.server = None;
    install_unless_joined(agent, id)?;
    Ok(encode_code(APPOINT_REQUEST_PREFIX, &req))
}

/// Install a finished badge (from the owner's root tool): for the appointment this device
/// waits for, or a new badge for the chief agent it already is.
async fn install_badge_code(agent: &Arc<Agent>, code: BadgeCode) -> anyhow::Result<EnrollOutcome> {
    let set = agent
        .revocations
        .read()
        .map(|s| s.clone())
        .unwrap_or_default();
    let mut outcome = Err(anyhow::anyhow!(
        "this device is not waiting for an appointment; run `hive-agent appoint-request` first"
    ));
    // Checked and installed under the identity lock, on what is current then: a newer
    // request entered meanwhile is never overwritten by this one (review P-04). Saved
    // before it counts: "joined" is never reported for a badge the disk lacks. The
    // request is always in memory: the process that keeps the state read it when it
    // opened it, and nothing else writes it meanwhile (review Q-01).
    agent.update_identity(|cur| {
        let mut id = cur
            .filter(|c| {
                matches!(c.pending, Some(Pending::Appoint { .. }))
                    || (c.is_ready() && c.role() == Some(Role::A))
            })?
            .clone();
        id.root = Some(code.root.clone());
        id.server = Some(code.server.trim_end_matches('/').to_string());
        // A chief agent has no B, whatever an older version kept (review Q-05).
        id.manager_link = None;
        match id.install_chain(code.chain.clone(), &set, crate::now()) {
            Ok(()) => {
                outcome = Ok(EnrollOutcome::Done);
                Some(id)
            }
            Err(e) => {
                outcome = Err(e);
                None
            }
        }
    })?;
    outcome
}

/// A C joins its B's private line and asks the B directly (D-12: never the desk).
async fn line_invite(agent: &Arc<Agent>, code: CInviteCode) -> anyhow::Result<EnrollOutcome> {
    refuse_if_set_up(agent)?;
    anyhow::ensure!(
        !agent.cfg.desk_only,
        "this device only uses the front desk; a private line needs the road"
    );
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

    // The same code again (`hive enroll` re-run while it waits): keep the key the request
    // was made with; a new key would be refused once B has answered the first (R-04).
    let again = agent.identity().is_some_and(|i| {
        matches!(&i.pending, Some(Pending::Line { invite_id, .. }) if invite_id == &code.invite_id)
    });
    if !again {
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
        install_unless_joined(agent, id)?;
    }
    // Always (re)apply the line from the code: if an earlier attempt saved the wait but not
    // the line (a failed write, a restart in between), entering the same code again
    // repairs it. Applying the same line twice changes nothing (review N-02).
    pin_manager(agent);
    agent
        .road
        .apply(code.device_id.as_str(), vec![code.line.clone()])
        .await?;
    // One background task asks B (R-04); this call only waits for the answer about this
    // code, for a fixed time (R-13). The line may take a while to come up (hole punching,
    // relay) and B may be asleep: after that the task keeps asking, and this says "waiting".
    tokio::spawn(resume(agent.clone()));
    agent.enroll_kick.notify_one();
    wait_for_answer(agent, &code.invite_id, LINE_FOREGROUND_WAIT).await
}

/// How long `hive enroll` with a line code waits in the foreground.
const LINE_FOREGROUND_WAIT: Duration = Duration::from_secs(300);

/// Wait until the request for `invite_id` is answered (or replaced), for at most `limit`.
async fn wait_for_answer(
    agent: &Arc<Agent>,
    invite_id: &Nonce,
    limit: Duration,
) -> anyhow::Result<EnrollOutcome> {
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        let id = agent
            .identity()
            .ok_or_else(|| anyhow::anyhow!("not set up"))?;
        if !waiting_for(&id, invite_id) {
            return settled(&id);
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(EnrollOutcome::Pending);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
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
            // B failed while answering (e.g. its database was busy): ask again (R-05).
            None
            | Some(
                ErrorCode::Unavailable | ErrorCode::Busy | ErrorCode::Timeout | ErrorCode::Internal,
            ) => LineAnswer::Later(e),
            Some(ErrorCode::Expired) => LineAnswer::Ended(EnrollFailReason::Expired),
            Some(_) => LineAnswer::Ended(EnrollFailReason::Rejected),
        },
    }
}

/// Pauses between a C's questions to its B: short at first, then growing.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Backoff {
    pub first: Duration,
    pub max: Duration,
}

const LINE_BACKOFF: Backoff = Backoff {
    first: Duration::from_secs(5),
    max: Duration::from_secs(60),
};

/// Sleep, unless a new code wakes us first.
async fn pause(agent: &Agent, d: Duration) {
    tokio::select! {
        _ = tokio::time::sleep(d) => {}
        _ = agent.enroll_kick.notified() => {}
    }
}

/// A C asks its B about the line request that is waiting **now**, until B gives a definite
/// answer or no line request waits any more. A newer code starts again with a short pause;
/// an answer about a replaced code installs nothing (`finish_main`/`end_enrollment` check).
async fn ask_line<F, Fut>(
    agent: &Arc<Agent>,
    backoff: Backoff,
    ask: &F,
) -> anyhow::Result<EnrollOutcome>
where
    F: Fn(std::net::IpAddr, u16, EnrollRequest) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<BadgeChain>>,
{
    let mut wait = backoff.first;
    let mut asking: Option<Nonce> = None;
    loop {
        let id = agent
            .identity()
            .ok_or_else(|| anyhow::anyhow!("not set up"))?;
        let Some((ip, port, invite_id, req)) = line_request(&id) else {
            return settled(&id);
        };
        if asking.as_ref() != Some(&invite_id) {
            wait = backoff.first;
            asking = Some(invite_id.clone());
        }
        match line_answer(ask(ip, port, req).await) {
            LineAnswer::Badge(chain) => {
                return finish_main(agent, &invite_id, chain, vec![]).await;
            }
            LineAnswer::Ended(reason) => return end_enrollment(agent, &invite_id, reason),
            LineAnswer::Later(e) => {
                tracing::info!("the managing device has not answered yet: {e}");
            }
        }
        pause(agent, wait).await;
        wait = (wait * 2).min(backoff.max);
    }
}

/// The background task (one per device, review R-04): keeps asking about whatever
/// enrollment is waiting — a main one at the desk, a C's at its B — until none is. Every
/// start of the agent and every `hive enroll` calls it; a second call returns at once
/// while the first runs, and the running one follows a newer code by itself.
pub async fn resume(agent: Arc<Agent>) {
    let ask = |ip, port, req: EnrollRequest| {
        let agent = agent.clone();
        async move {
            let pc = agent
                .peers()
                .ok_or_else(|| anyhow::anyhow!("peer connections are not ready yet"))?;
            pc.line_post::<_, BadgeChain>(ip, port, "/peer/v1/line/enroll", &req)
                .await
        }
    };
    serve_pending(&agent, LINE_BACKOFF, ask).await;
}

pub(crate) async fn serve_pending<F, Fut>(agent: &Arc<Agent>, backoff: Backoff, ask: F)
where
    F: Fn(std::net::IpAddr, u16, EnrollRequest) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<BadgeChain>>,
{
    let Ok(_only) = agent.enroll_asker.try_lock() else {
        return;
    };
    let mut served: Option<Nonce> = None;
    loop {
        let Some(id) = agent.identity() else { return };
        let waiting = match &id.pending {
            Some(Pending::Main { invite_id, .. } | Pending::Line { invite_id, .. }) => {
                invite_id.clone()
            }
            _ => return,
        };
        // The same request again right after an answer means it could not be settled
        // (e.g. a badge dated in the future, a disk error): do not spin.
        if served.as_ref() == Some(&waiting) {
            pause(agent, backoff.max).await;
        }
        served = Some(waiting);
        let result = match &id.pending {
            Some(Pending::Main { .. }) => poll_pending(agent, None).await,
            _ => ask_line(agent, backoff, &ask).await,
        };
        if let Err(e) = result {
            tracing::warn!("enrollment: {e}");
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

/// Used by tests and the root tool: make a device id from a name.
pub fn id_from_name(name: &str) -> DeviceId {
    hive_crypto::rand::device_id_from_hint(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cut_code_is_not_reported_as_an_unreachable_desk() {
        let code = encode_code(INVITE_CODE_PREFIX, &serde_json::json!({ "v": 1 }));
        let e = whole::<InviteCode>(INVITE_CODE_PREFIX, &code[..code.len() - 3]).unwrap_err();
        assert_eq!(
            e.downcast_ref::<ErrorBody>().map(|b| b.code),
            Some(ErrorCode::Invalid)
        );
    }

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
            refused(ErrorCode::Internal),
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
