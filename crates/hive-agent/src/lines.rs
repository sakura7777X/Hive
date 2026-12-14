//! B's private lines to its Cs (plan §6.3, 铁律 5): one EasyTier network per C, with the B
//! as its management node. The B signs the C's badge (`manager` = this B) and relays the
//! C's heartbeats to the desk.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use hive_crypto::issue::{IssuerKey, issue_badge};
use hive_proto::audit::AuditKind;
use hive_proto::badge::{BadgeBody, BadgeChain, HolderKind, Issuer, default_validity_secs};
use hive_proto::ids::{DeviceId, Role};
use hive_proto::invite::{C_INVITE_CODE_PREFIX, CInviteCode, EnrollRequest};
use hive_proto::limits::{
    BADGE_RENEW_BEFORE_SECS, CREDENTIAL_RENEW_BEFORE_SECS, CREDENTIAL_TTL_SECS,
};
use hive_proto::net::{AssignmentPhase, NetKind, NetworkAssignment, RelayData, RoadAuth};
use hive_proto::signed::encode_code;
use hive_proto::ws::{CLineReport, DeviceFrame, PeerEntry};
use rusqlite::{OptionalExtension, params};

use crate::agent::Agent;
use crate::cside::{LineSyncRequest, LineSyncResponse};
use crate::peer_api::PeerKey;

#[derive(Clone, Debug)]
pub struct Line {
    pub c: DeviceId,
    pub name: String,
    pub assignment: NetworkAssignment,
    pub b_ip: String,
    pub c_ip: String,
    pub state: String,
    pub c_chain: Option<BadgeChain>,
}

pub fn list(agent: &Agent) -> Vec<Line> {
    agent
        .store
        .with(|c| {
            let mut st = c.prepare("SELECT c, name, assignment, b_ip, c_ip, state, c_chain FROM clines WHERE state != 'removed' ORDER BY slot")?;
            let rows = st.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                ))
            })?;
            Ok(rows.filter_map(|r| r.ok()).collect::<Vec<_>>())
        })
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(c, name, a, b_ip, c_ip, state, chain)| {
            Some(Line {
                c: DeviceId::parse(&c).ok()?,
                name,
                assignment: serde_json::from_str(&a).ok()?,
                b_ip,
                c_ip,
                state,
                c_chain: chain.and_then(|s| serde_json::from_str(&s).ok()),
            })
        })
        .collect()
}

pub fn is_line(agent: &Agent, c: &DeviceId) -> bool {
    list(agent).iter().any(|l| &l.c == c && l.state == "active")
}

/// Desk assignments + our own private lines (B only).
pub fn merged_assignments(
    agent: &Agent,
    mut desk: Vec<NetworkAssignment>,
) -> Vec<NetworkAssignment> {
    if agent.identity().and_then(|i| i.role()) == Some(Role::B) {
        desk.retain(|a| !a.id.starts_with("cline:"));
        desk.extend(list(agent).into_iter().map(|l| l.assignment));
    }
    desk
}

/// Roster entries for our Cs (so TLS to them is pinned) and the report for the desk.
pub fn refresh(agent: &Agent) {
    let lines = list(agent);
    let entries: Vec<PeerEntry> = lines
        .iter()
        .filter_map(|l| {
            let chain = l.c_chain.as_ref()?;
            let leaf = chain.leaf()?.decode_unverified().ok()?;
            Some(PeerEntry {
                device_id: l.c.clone(),
                role: Role::C,
                manager: leaf.manager,
                name: l.name.clone(),
                pubkey: leaf.pubkey,
                enc_pubkey: leaf.enc_pubkey,
                ipv4: Some(l.c_ip.clone()),
                peer_port: agent.cfg.peer_port,
                revoked: false,
            })
        })
        .collect();
    agent.directory.set_lines(entries);
    let reports: Vec<CLineReport> = lines
        .iter()
        .filter_map(|l| {
            Some(CLineReport {
                c: l.c.clone(),
                network_name: l.assignment.network_name.clone(),
                c_chain: l.c_chain.clone()?,
                c_line_ip: l.c_ip.clone(),
                b_line_ip: l.b_ip.clone(),
            })
        })
        .collect();
    agent
        .desk
        .send(DeviceFrame::ReportCLines { lines: reports });
}

fn next_slot(agent: &Agent) -> anyhow::Result<u8> {
    let used: Vec<i64> = agent.store.with(|c| {
        let mut st = c.prepare("SELECT slot FROM clines WHERE state != 'removed'")?;
        let r = st.query_map([], |r| r.get(0))?;
        Ok(r.filter_map(|x| x.ok()).collect())
    })?;
    (1u8..=250)
        .find(|s| !used.contains(&(*s as i64)))
        .ok_or_else(|| anyhow::anyhow!("no free line slots"))
}

/// `hive c add --name worker-7` → a one-time code for the C (contains its road credential).
pub async fn add(agent: &Arc<Agent>, name: &str) -> anyhow::Result<String> {
    let (id, me) = agent.me()?;
    anyhow::ensure!(me.role == Role::B, "only a standard agent manages clients");
    let main = agent
        .road
        .assignments()
        .into_iter()
        .find(|a| a.id == "main")
        .ok_or_else(|| anyhow::anyhow!("join the main network first"))?;
    let slot = next_slot(agent)?;
    let c_id = hive_crypto::rand::device_id_from_hint(name);
    let secret = hive_crypto::rand::random_base62(32);
    let line_id = format!("cline:{c_id}");
    let (b_ip, c_ip) = (format!("10.89.{slot}.1"), format!("10.89.{slot}.2"));
    let b_side = NetworkAssignment {
        id: line_id.clone(),
        kind: NetKind::CLine {
            b: me.device_id.clone(),
            c: c_id.clone(),
        },
        network_name: hive_crypto::rand::network_name(),
        auth: RoadAuth::Secret {
            network_secret: secret,
        },
        ipv4: format!("{b_ip}/29"),
        peers: main.peers.clone(),
        listeners: vec![],
        relay_data: RelayData::Normal,
        private_mode: true,
        secure_mode: true,
        relay_network_whitelist: None,
        revision: 1,
        phase: AssignmentPhase::Active,
        generation: 0,
    };
    let invite_id = hive_crypto::new_nonce();
    agent.store.with(|c| {
        c.execute(
            "INSERT INTO clines (c, name, assignment, b_ip, c_ip, slot, credential_id, invite_id, c_chain, state, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, '', ?7, NULL, 'invited', ?8)",
            params![c_id.as_str(), name, serde_json::to_string(&b_side).unwrap_or_default(), b_ip, c_ip, slot as i64, invite_id.as_str(), crate::now()],
        )
        .map(|_| ())
    })?;
    // Bring the line up next to the main network (restarts EasyTier briefly — lab §9).
    let all = merged_assignments(agent, agent.road.assignments());
    agent.road.apply(id.device_id.as_str(), all).await?;
    let cli = agent
        .road
        .cli(&line_id)
        .ok_or_else(|| anyhow::anyhow!("road not running"))?;
    let mut ready = false;
    for _ in 0..30 {
        if cli.node_info().await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    anyhow::ensure!(ready, "the private line did not come up");
    let credential_id = uuid::Uuid::new_v4().to_string();
    let cred = cli
        .credential_generate(&hive_et::cli::CredentialRequest {
            credential_id: credential_id.clone(),
            ttl_secs: CREDENTIAL_TTL_SECS as u64,
            allow_relay: false,
            groups: vec![],
            reusable: false,
        })
        .await?;
    agent.store.with(|c| {
        c.execute(
            "UPDATE clines SET credential_id = ?1, credential_expires = ?2 WHERE c = ?3",
            params![
                credential_id,
                crate::now() + CREDENTIAL_TTL_SECS,
                c_id.as_str()
            ],
        )
        .map(|_| ())
    })?;
    let mut c_side = b_side.clone();
    c_side.auth = RoadAuth::Credential {
        credential: cred.credential_secret,
    };
    c_side.ipv4 = format!("{c_ip}/29");
    let secret = hive_crypto::rand::random_secret_b64();
    let expires = crate::now() + 7 * 86_400;
    crate::issuer::store_invite(
        agent,
        &invite_id,
        "line",
        &c_id,
        Role::C,
        name,
        &secret,
        expires,
    )?;
    let code = CInviteCode {
        v: hive_proto::PROTO_VERSION,
        invite_id,
        device_id: c_id.clone(),
        name: name.to_string(),
        root: id
            .root
            .clone()
            .ok_or_else(|| anyhow::anyhow!("no trust anchor"))?,
        b_chain: id.chain.clone().unwrap_or_default(),
        line: c_side,
        b_line_ip: b_ip,
        b_peer_port: agent.cfg.peer_port,
        secret,
        expires_at: expires,
    };
    agent.audit.record(
        AuditKind::Enroll,
        Some(&me.device_id),
        Some(&c_id),
        format!("opened a private line for {name}"),
        serde_json::Value::Null,
    );
    Ok(encode_code(C_INVITE_CODE_PREFIX, &code))
}

/// Remove a C: revoke its badge and credential, take the line down.
pub async fn remove(agent: &Arc<Agent>, c: &DeviceId) -> anyhow::Result<()> {
    let (id, _) = agent.me()?;
    let line = list(agent)
        .into_iter()
        .find(|l| &l.c == c)
        .ok_or_else(|| anyhow::anyhow!("no such client"))?;
    if line.c_chain.is_some() {
        crate::issuer::revoke(agent, c, "removed by its manager").await?;
    }
    if let Some(cli) = agent.road.cli(&line.assignment.id) {
        let creds: Option<(String, Option<String>)> = agent
            .store
            .with(|cn| {
                cn.query_row(
                    "SELECT credential_id, pending_credential_id FROM clines WHERE c = ?1",
                    params![c.as_str()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
            })
            .ok()
            .flatten();
        if let Some((cred, pending)) = creds {
            for id in std::iter::once(cred).chain(pending) {
                if !id.is_empty() {
                    let _ = cli.credential_revoke(&id).await;
                }
            }
        }
    }
    agent.store.with(|cn| {
        cn.execute(
            "UPDATE clines SET state = 'removed' WHERE c = ?1",
            params![c.as_str()],
        )
        .map(|_| ())
    })?;
    let all = merged_assignments(agent, agent.road.assignments());
    agent.road.apply(id.device_id.as_str(), all).await?;
    refresh(agent);
    Ok(())
}

fn bad(status: StatusCode, msg: &str) -> Response {
    (
        status,
        Json(serde_json::json!({ "code": "forbidden", "message": msg })),
    )
        .into_response()
}

/// `POST /peer/v1/line/enroll` — a C redeems its code over the line.
pub async fn http_enroll(
    State(agent): State<Arc<Agent>>,
    Extension(key): Extension<PeerKey>,
    Json(req): Json<EnrollRequest>,
) -> Response {
    let Ok((id, me)) = agent.me() else {
        return bad(StatusCode::SERVICE_UNAVAILABLE, "not ready");
    };
    if me.role != Role::B || key.0 != req.pubkey {
        return bad(StatusCode::FORBIDDEN, "key mismatch");
    }
    let row: Option<(String, String, i64, i64)> = agent
        .store
        .with(|c| {
            c.query_row(
                "SELECT device_id, secret, expires_at, used FROM invites WHERE id = ?1 AND kind = 'line'",
                params![req.invite_id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
        })
        .ok()
        .flatten();
    let Some((dev, secret, expires, used)) = row else {
        return bad(StatusCode::FORBIDDEN, "unknown code");
    };
    let ok = used == 0
        && expires >= crate::now()
        && dev == req.device_id.as_str()
        && hive_crypto::proofs::check_enroll_proof(
            &secret,
            &req.invite_id,
            &req.pubkey,
            &req.enc_pubkey,
            &req.proof,
        );
    if !ok {
        return bad(StatusCode::FORBIDDEN, "proof does not match");
    }
    let Some(line) = list(&agent).into_iter().find(|l| l.c == req.device_id) else {
        return bad(StatusCode::FORBIDDEN, "no line");
    };
    let now = crate::now();
    let body = BadgeBody {
        v: hive_proto::PROTO_VERSION,
        device_id: req.device_id.clone(),
        name: line.name.clone(),
        role: Role::C,
        manager: Some(me.device_id.clone()),
        holder: HolderKind::Agent,
        pubkey: req.pubkey.clone(),
        enc_pubkey: Some(req.enc_pubkey),
        issuer: Issuer::Device(me.device_id.clone()),
        issued_at: now,
        valid_until: now + default_validity_secs(Role::C),
        serial: hive_crypto::new_serial(),
    };
    let Some(chain) = id.chain.clone() else {
        return bad(StatusCode::SERVICE_UNAVAILABLE, "no badge");
    };
    match issue_badge(
        IssuerKey::Device {
            key: &id.key,
            chain: &chain,
        },
        body,
    ) {
        Ok(c_chain) => {
            crate::issuer::mark_used(&agent, &req.invite_id);
            let _ = agent.store.with(|c| {
                c.execute(
                    "UPDATE clines SET c_chain = ?1, state = 'active' WHERE c = ?2",
                    params![
                        serde_json::to_string(&c_chain).unwrap_or_default(),
                        req.device_id.as_str()
                    ],
                )
                .map(|_| ())
            });
            refresh(&agent);
            agent.audit.record(
                AuditKind::BadgeIssue,
                Some(&me.device_id),
                Some(&req.device_id),
                format!("client {} joined", line.name),
                serde_json::Value::Null,
            );
            agent.notify(
                hive_proto::ws::NotifyLevel::Info,
                "client_joined",
                "新的外包机已连接",
                line.name.clone(),
            );
            Json(c_chain).into_response()
        }
        Err(e) => bad(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

/// The caller supplies a hash, never a URL. Only fetch its assigned signed artifact.
pub(crate) async fn http_update(
    State(agent): State<Arc<Agent>>,
    Extension(key): Extension<PeerKey>,
    Json(req): Json<crate::update::LineDownload>,
) -> Response {
    let Ok((id, me)) = agent.me() else {
        return bad(StatusCode::SERVICE_UNAVAILABLE, "not ready");
    };
    let Some(root) = id.root else {
        return bad(StatusCode::SERVICE_UNAVAILABLE, "not ready");
    };
    let client = agent
        .revocations
        .read()
        .ok()
        .and_then(|set| hive_crypto::verify_chain(&req.chain, &root, crate::now(), &set).ok());
    let Some(c) = client.filter(|c| {
        me.role == Role::B
            && c.role() == Role::C
            && c.manager() == Some(&me.device_id)
            && c.pubkey() == &key.0
            && is_line(&agent, c.device_id())
    }) else {
        return bad(StatusCode::FORBIDDEN, "not my client");
    };
    let busy = agent.busy.transfer().await;
    match crate::update::for_client(&agent, c.device_id(), &req.sha256).await {
        Ok(bytes) => busy
            .until_sent(axum::body::Body::from(bytes))
            .into_response(),
        Err(_) => bad(StatusCode::BAD_GATEWAY, "update unavailable"),
    }
}

/// `POST /peer/v1/line/sync` — a C's heartbeat; forwarded to the desk.
pub async fn http_sync(
    State(agent): State<Arc<Agent>>,
    Extension(key): Extension<PeerKey>,
    Json(req): Json<LineSyncRequest>,
) -> Response {
    let Ok((id, me)) = agent.me() else {
        return bad(StatusCode::SERVICE_UNAVAILABLE, "not ready");
    };
    let Some(root) = id.root.clone() else {
        return bad(StatusCode::SERVICE_UNAVAILABLE, "not ready");
    };
    let now = crate::now();
    let set = agent
        .revocations
        .read()
        .map(|s| s.clone())
        .unwrap_or_default();
    let Ok(c) = hive_crypto::verify_chain(&req.chain, &root, now, &set) else {
        return bad(StatusCode::FORBIDDEN, "bad badge");
    };
    if c.role() != Role::C || c.manager() != Some(&me.device_id) || c.pubkey() != &key.0 {
        return bad(StatusCode::FORBIDDEN, "not my client");
    }
    let Ok(hb) = hive_crypto::verify_by(&req.hb, c.pubkey()) else {
        return bad(StatusCode::FORBIDDEN, "invalid heartbeat");
    };
    if &hb.device_id != c.device_id() {
        return bad(StatusCode::FORBIDDEN, "wrong device");
    }
    agent.desk.send(DeviceFrame::RelayHeartbeat {
        hb: req.hb,
        chain: req.chain,
    });
    let renewed = if c.leaf.valid_until - now < BADGE_RENEW_BEFORE_SECS {
        id.chain.as_ref().and_then(|chain| {
            hive_crypto::issue::renew_badge(
                IssuerKey::Device {
                    key: &id.key,
                    chain,
                },
                &c.leaf,
                now,
            )
            .ok()
        })
    } else {
        None
    };
    if let Some(ch) = &renewed {
        let _ = agent.store.with(|cn| {
            cn.execute(
                "UPDATE clines SET c_chain = ?1 WHERE c = ?2",
                params![
                    serde_json::to_string(ch).unwrap_or_default(),
                    c.device_id().as_str()
                ],
            )
            .map(|_| ())
        });
    }
    let road = renew_road(&agent, &me.device_id, c.device_id(), req.road_revision).await;
    Json(LineSyncResponse {
        revocations: set.notices().to_vec(),
        restores: set.restores().to_vec(),
        renewed,
        manager_name: id.name.clone(),
        road,
        update_offer: crate::update::line_offer(&agent, &hb),
    })
    .into_response()
}

/// What to do about a C's road credential on one sync (review F-03). Same overlap as the
/// main network: a new credential is issued 15 days before the old one runs out and offered
/// on every sync; the old one is revoked only when the C has reached us over the road with
/// the new config — which proves the new credential works.
#[derive(Debug, PartialEq, Eq)]
enum Renewal {
    Nothing,
    /// Issue a new credential and offer it.
    Start,
    /// Offer the pending credential again.
    Offer,
    /// The C runs the new config: revoke the old credential.
    Confirm,
}

fn renewal_step(
    now: i64,
    expires: i64,
    pending: bool,
    c_revision: u64,
    running: Option<u64>,
) -> Renewal {
    match (pending, running) {
        (true, Some(r)) if r == c_revision + 1 => Renewal::Confirm,
        (true, _) => Renewal::Offer,
        (false, _) if expires - now < CREDENTIAL_RENEW_BEFORE_SECS => Renewal::Start,
        (false, _) => Renewal::Nothing,
    }
}

async fn renew_road(
    agent: &Agent,
    me: &DeviceId,
    c: &DeviceId,
    running: Option<u64>,
) -> Option<NetworkAssignment> {
    type Row = (String, String, String, i64, Option<String>, i64);
    let (b_side, c_ip, old_id, expires, pending, c_revision): Row = agent
        .store
        .with(|cn| {
            cn.query_row(
                "SELECT assignment, c_ip, credential_id, credential_expires, pending_credential_id, c_revision
                 FROM clines WHERE c = ?1 AND state = 'active'",
                params![c.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()
        })
        .ok()
        .flatten()?;
    let b_side: NetworkAssignment = serde_json::from_str(&b_side).ok()?;
    let cli = agent.road.cli(&b_side.id)?;
    let now = crate::now();
    let c_revision = c_revision.max(1) as u64;
    match renewal_step(now, expires, pending.is_some(), c_revision, running) {
        Renewal::Nothing => None,
        Renewal::Confirm => {
            let new_id = pending?;
            if !old_id.is_empty() && cli.credential_revoke(&old_id).await.is_err() {
                // A refusal can also mean it is already gone (an earlier attempt revoked
                // it but did not get to record that): only the list can tell.
                let gone = cli
                    .credential_list()
                    .await
                    .is_ok_and(|l| l.iter().all(|r| r.credential_id != old_id));
                if !gone {
                    tracing::warn!("revoking the old private-line credential failed; will retry");
                    return None;
                }
            }
            let new_expiry = cli
                .credential_list()
                .await
                .ok()
                .and_then(|l| l.into_iter().find(|r| r.credential_id == new_id))
                .map(|r| r.expiry_unix)
                .unwrap_or(now + CREDENTIAL_TTL_SECS);
            agent
                .store
                .with(|cn| {
                    cn.execute(
                        "UPDATE clines SET credential_id = ?1, pending_credential_id = NULL,
                         c_revision = ?2, credential_expires = ?3 WHERE c = ?4",
                        params![new_id, (c_revision + 1) as i64, new_expiry, c.as_str()],
                    )
                    .map(|_| ())
                })
                .ok()?;
            agent.audit.record(
                AuditKind::Rekey,
                Some(me),
                Some(c),
                "renewed a private line's road credential".to_string(),
                serde_json::Value::Null,
            );
            None
        }
        Renewal::Start | Renewal::Offer => {
            let new_id = pending.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
            // Asking again with the same id returns the same credential (lab §3), so the
            // secret itself is never stored here.
            let cred = cli
                .credential_generate(&hive_et::cli::CredentialRequest {
                    credential_id: new_id.clone(),
                    ttl_secs: CREDENTIAL_TTL_SECS as u64,
                    allow_relay: false,
                    groups: vec![],
                    reusable: false,
                })
                .await
                .ok()?;
            agent
                .store
                .with(|cn| {
                    cn.execute(
                        "UPDATE clines SET pending_credential_id = ?1 WHERE c = ?2",
                        params![new_id, c.as_str()],
                    )
                    .map(|_| ())
                })
                .ok()?;
            let mut a = b_side;
            a.auth = RoadAuth::Credential {
                credential: cred.credential_secret,
            };
            a.ipv4 = format!("{c_ip}/29");
            a.revision = c_revision + 1;
            Some(a)
        }
    }
}

#[cfg(test)]
mod renewal_tests {
    use super::*;

    #[test]
    fn renewal_follows_the_overlap_rules() {
        let day = 86_400;
        let now = 1_000 * day;
        // Plenty of time left.
        assert_eq!(
            renewal_step(now, now + 20 * day, false, 1, Some(1)),
            Renewal::Nothing
        );
        // 15 days before expiry: issue a new credential.
        assert_eq!(
            renewal_step(now, now + 14 * day, false, 1, Some(1)),
            Renewal::Start
        );
        // Old Cs that do not report their revision still get it offered.
        assert_eq!(
            renewal_step(now, now + 14 * day, false, 1, None),
            Renewal::Start
        );
        // Pending and the C still runs the old config: offer again, keep the old one.
        assert_eq!(
            renewal_step(now, now + 14 * day, true, 1, Some(1)),
            Renewal::Offer
        );
        assert_eq!(renewal_step(now, now - day, true, 1, None), Renewal::Offer);
        // The C reached us with the new revision: retire the old credential.
        assert_eq!(
            renewal_step(now, now + 14 * day, true, 1, Some(2)),
            Renewal::Confirm
        );
    }
}
