use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use hive_crypto::RootKey;
use hive_crypto::issue::{IssuerKey, issue_badge};
use hive_proto::Role;
use hive_proto::badge::{BadgeBody, HolderKind, Issuer, default_validity_secs};
use hive_proto::invite::{BADGE_CODE_PREFIX, BadgeCode};
use hive_proto::net::{AssignmentPhase, NetKind, NetworkAssignment, RelayData, RoadAuth};
use hive_proto::release::{Artifact, Package, ReleaseManifest};
use hive_proto::signed::encode_code;
use hive_proto::ui::EnrollFailReason;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;

use crate::agent::Agent;
use crate::config::AgentConfig;
use crate::identity::{Identity, ManagerLink, Pending};
use crate::{cside, enroll, local_api, now, update};

fn release(version: &str) -> ReleaseManifest {
    ReleaseManifest {
        v: 1,
        version: version.into(),
        published_at: now(),
        easytier_version: "2.6.4".into(),
        notes: String::new(),
        artifacts: [Package::Full, Package::Compact]
            .map(|package| Artifact {
                target: update::target_triple().into(),
                package,
                url: "https://invalid.invalid".into(),
                size: 0,
                sha256: hive_crypto::sha256_hex(b""),
            })
            .to_vec(),
        cli: vec![],
    }
}

#[tokio::test]
async fn installed_offer_is_hidden_rejected_and_conditionally_removed() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let agent = empty(dir.path());
    let key = hive_crypto::DeviceKey::generate();
    let stored = |v| serde_json::to_string(&key.sign(&release(v))).unwrap();
    let old = stored(crate::agent::AGENT_VERSION);
    agent.store.kv_set("update_offer", &old).unwrap();
    assert!(update::available(&agent).is_none());
    assert_eq!(
        update::install_offered(&agent)
            .await
            .unwrap_err()
            .to_string(),
        "not a newer release"
    );
    update::reconcile(&agent);
    assert!(agent.store.kv_get("update_offer").unwrap().is_none());
    agent
        .store
        .kv_set("update_offer", &stored("9.0.0"))
        .unwrap();
    agent.store.kv_remove_if("update_offer", &old).unwrap();
    update::reconcile(&agent);
    assert_eq!(update::available(&agent).unwrap().version, "9.0.0");
    let _flight = agent.installing.lock().await;
    assert_eq!(
        update::install_offered(&agent)
            .await
            .unwrap_err()
            .to_string(),
        "update in progress"
    );
}

fn empty(dir: &Path) -> Arc<Agent> {
    Agent::open(AgentConfig {
        state_dir: Some(dir.into()),
        depot_dir: Some(dir.join("depot")),
        ..Default::default()
    })
    .unwrap()
}

fn badge(id: &Identity, role: Role) -> BadgeBody {
    BadgeBody {
        v: 1,
        device_id: id.device_id.clone(),
        name: id.name.clone(),
        role,
        manager: id.manager_link.as_ref().map(|l| l.b.clone()),
        holder: HolderKind::Agent,
        pubkey: id.key.public(),
        enc_pubkey: Some(id.enc.public()),
        issuer: id
            .manager_link
            .as_ref()
            .map(|l| Issuer::Device(l.b.clone()))
            .unwrap_or(Issuer::Root),
        issued_at: now(),
        valid_until: now() + default_validity_secs(role),
        serial: hive_crypto::new_serial(),
    }
}

#[tokio::test]
async fn standalone_enroll_uses_live_service_identity() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    // The request is made by the tool while the service is not running; the service then
    // starts with it, and the code goes through the service.
    let tool = empty(dir.path());
    enroll::appoint_request(&tool, "chief").unwrap();
    let root = RootKey::from_seed_for_tests(hive_crypto::random_bytes());
    let code = encode_code(
        BADGE_CODE_PREFIX,
        &BadgeCode {
            v: 1,
            root: root.public(),
            server: "https://desk.invalid".into(),
            chain: issue_badge(
                IssuerKey::Root(&root),
                badge(&tool.identity().unwrap(), Role::A),
            )
            .unwrap(),
        },
    );
    drop(tool);
    let agent = empty(dir.path());
    let (client, server) = tokio::io::duplex(8192);
    let api = TowerToHyperService::new(local_api::router(agent.clone()));
    let service = tokio::spawn(async move {
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(server), api)
            .await
            .unwrap();
    });
    assert!(matches!(
        agent.identity().unwrap().pending,
        Some(Pending::Appoint { .. })
    ));
    assert_eq!(
        enroll::live(client, &agent.local_token, code)
            .await
            .unwrap(),
        enroll::EnrollOutcome::Done
    );
    assert_eq!(agent.me().unwrap().1.role, Role::A);
    service.await.unwrap();
}

fn manager(agent: &Agent) -> Identity {
    let root = RootKey::from_seed_for_tests(hive_crypto::random_bytes());
    manager_with_root(agent, &root)
}

fn manager_with_root(agent: &Agent, root: &RootKey) -> Identity {
    let mut b =
        Identity::create(&agent.paths, "manager".parse().unwrap(), "manager".into()).unwrap();
    b.root = Some(root.public());
    let chain = issue_badge(IssuerKey::Root(root), badge(&b, Role::B)).unwrap();
    b.install_chain(chain, &Default::default(), now()).unwrap();
    agent.set_identity(b.clone());
    b
}

pub(crate) fn main_road(revision: u64) -> NetworkAssignment {
    NetworkAssignment {
        id: "main".into(),
        kind: NetKind::Main,
        network_name: hive_crypto::rand::network_name(),
        auth: RoadAuth::Secret {
            network_secret: hive_crypto::rand::random_base62(32),
        },
        ipv4: "10.88.0.5/24".into(),
        peers: vec![],
        listeners: vec![],
        relay_data: RelayData::Normal,
        private_mode: true,
        secure_mode: false,
        relay_network_whitelist: None,
        revision,
        phase: AssignmentPhase::Active,
        generation: revision,
    }
}

#[cfg(feature = "manage")]
#[tokio::test]
async fn private_invites_share_only_their_own_line_secret_and_follow_main_peers() {
    use crate::lines;
    use hive_proto::invite::{C_INVITE_CODE_PREFIX, CInviteCode};
    use hive_proto::net::BootstrapPeer;
    use hive_proto::signed::decode_code;

    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let b = empty(dir.path());
    let id = manager(&b);
    let host = id.device_id.as_str();
    let mut main = main_road(1);
    b.apply_networks(host, Some(vec![main.clone()]))
        .await
        .unwrap();
    let mut invites = vec![];
    for name in ["first", "second"] {
        let code = lines::add(&b, name).await.unwrap();
        let invite: CInviteCode = decode_code(C_INVITE_CODE_PREFIX, &code).unwrap();
        assert!(matches!(invite.line.auth, RoadAuth::Secret { .. }));
        assert!(!invite.line.secure_mode && invite.line.auth != main.auth);
        invites.push(invite.line);
    }
    assert!(invites[0].auth != invites[1].auth);
    main.peers.push(BootstrapPeer {
        uri: "tcp://relay.invalid:11010".into(),
        public_key: None,
    });
    for _ in 0..2 {
        b.apply_networks(host, Some(vec![main.clone()]))
            .await
            .unwrap();
    }
    let lines = lines::list(&b);
    assert_eq!(lines.len(), 2);
    for (line, invite) in lines.iter().zip(invites) {
        let a = &line.assignment;
        assert!(!a.secure_mode && a.auth == invite.auth);
        assert_eq!(a.revision, invite.revision + 1);
        assert_eq!(a.peers, main.peers);
        assert_ne!(a.ipv4, invite.ipv4);
        assert!(b.road.assignments().contains(a));
    }
    b.road.stop().await;
}

#[cfg(feature = "manage")]
#[tokio::test]
async fn c_only_canary_survives_manager_restart_and_schedules_only_c() {
    use crate::peer_api::PeerKey;
    use axum::Json;
    use axum::extract::{Extension, State};
    use hive_proto::release::{RolloutOrder, RolloutStage};

    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let root = RootKey::from_seed_for_tests(hive_crypto::random_bytes());
    let key = hive_crypto::DeviceKey::generate();
    let open = |name| {
        let mut agent = empty(&dir.path().join(name));
        Arc::get_mut(&mut agent).unwrap().update_key = Some(key.public());
        agent
    };
    let b = open("manager");
    let manager = manager_with_root(&b, &root);
    let c = open("client");
    join_line(&c, &manager);
    let child = c.identity().unwrap();
    let assignment = serde_json::json!({
        "id":"cline:child","kind":{"kind":"c_line","b":"manager","c":"child"},
        "network_name":"test","auth":{"kind":"secret","network_secret":"dummy"},
        "ipv4":"10.89.1.1/29","peers":[],"relay_data":"normal","private_mode":true,
        "secure_mode":false,"revision":1,"phase":{"phase":"active"}
    });
    b.store
        .with(|db| {
            db.execute(
                "INSERT INTO clines (c, name, assignment, b_ip, c_ip, slot, credential_id, invite_id, c_chain, state, created_at)
                 VALUES ('child','child',?1,'10.89.1.1','10.89.1.2',1,'','',?2,'active',0)",
                [
                    assignment.to_string(),
                    serde_json::to_string(&child.chain).unwrap(),
                ],
            )
        })
        .unwrap();
    let a = Identity::create(&open("a").paths, "chief".parse().unwrap(), "chief".into()).unwrap();
    let chain = issue_badge(IssuerKey::Root(&root), badge(&a, Role::A)).unwrap();
    let manifest = key.sign(&release("9.0.0"));
    let order = a.key.sign(&RolloutOrder {
        v: 1,
        id: hive_crypto::new_nonce(),
        version: "9.0.0".into(),
        issuer: a.device_id,
        issued_at: now(),
        manifest_sha256: hive_crypto::sha256_hex(&manifest.payload_bytes().unwrap()),
        stages: vec![
            RolloutStage {
                devices: vec![child.device_id.clone()],
                percent: 0,
                wait_secs: 0,
            },
            RolloutStage {
                devices: vec![],
                percent: 100,
                wait_secs: 60,
            },
        ],
    });
    assert!(
        update::offer(
            &b,
            manifest.clone(),
            order.clone(),
            Some(0),
            vec![manager.device_id],
            Some(chain.clone())
        )
        .is_err()
    );
    update::offer(
        &b,
        manifest,
        order,
        Some(0),
        vec![child.device_id],
        Some(chain),
    )
    .unwrap();
    assert!(update::available(&b).is_none());
    drop(b);
    let b = open("manager");
    let (_, req) = cside::request(&c, Default::default()).await.unwrap();
    let resp = crate::lines::http_sync(
        State(b.clone()),
        Extension(PeerKey(child.key.public())),
        Json(req),
    )
    .await;
    assert!(resp.status().is_success());
    let body = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
    let response: cside::LineSyncResponse = serde_json::from_slice(&body).unwrap();
    let road = response.road.as_ref().unwrap();
    assert_eq!(road.ipv4, "10.89.1.2/29");
    assert!(!road.secure_mode && matches!(road.auth, RoadAuth::Secret { .. }));
    cside::apply(&c, response);
    assert_eq!(update::available(&c).unwrap().version, "9.0.0");
    assert!(futures::poll!(Box::pin(c.update_ready.notified())).is_ready());
    assert!(futures::poll!(Box::pin(b.update_ready.notified())).is_pending());
    let (_, req) = cside::request(&c, Default::default()).await.unwrap();
    let mut hb = req.hb.decode_unverified().unwrap();
    hb.agent_version = "9.0.0".into();
    assert!(update::line_offer(&b, &hb).is_some());
    hb.update_confirmed = true;
    assert!(update::line_offer(&b, &hb).is_none());
    assert!(b.store.kv_get("line_update:child").unwrap().is_none());
}

fn join_line(agent: &Agent, b: &Identity) {
    let mut c = Identity::create(&agent.paths, "child".parse().unwrap(), "child".into()).unwrap();
    c.root = b.root.clone();
    c.manager_link = Some(ManagerLink {
        b: b.device_id.clone(),
        b_pubkey: b.key.public(),
        b_ip: "10.89.1.1".into(),
        b_port: 7443,
    });
    agent.set_identity(c.clone());
    let chain = issue_badge(
        IssuerKey::Device {
            key: &b.key,
            chain: b.chain.as_ref().unwrap(),
        },
        badge(&c, Role::C),
    )
    .unwrap();
    c.install_chain(chain, &Default::default(), now()).unwrap();
    agent.set_identity(c);
}

#[tokio::test]
async fn live_line_enrollment_wakes_sync_without_restart() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let b = manager(&empty(&dir.path().join("b")));
    let agent = empty(&dir.path().join("c"));
    let role = agent.wait_role();
    tokio::pin!(role);
    assert!(futures::poll!(&mut role).is_pending());
    join_line(&agent, &b);
    assert_eq!(futures::poll!(&mut role), std::task::Poll::Ready(Role::C));
    for seq in 0..2 {
        let (link, req) = cside::request(&agent, Default::default()).await.unwrap();
        assert_eq!(link.b, b.device_id);
        assert_eq!(
            hive_crypto::verify_by(&req.hb, &agent.me().unwrap().1.pubkey)
                .unwrap()
                .seq,
            seq
        );
    }
    assert!(!agent.desk.is_connected());
}

/// A fake desk that answers every enrollment poll with `state`, after `before` ran.
async fn fake_desk(
    state: serde_json::Value,
    before: impl Fn() + Clone + Send + Sync + 'static,
) -> String {
    let app = axum::Router::new().route(
        "/api/v1/enroll/{id}",
        axum::routing::get(move || {
            let (state, before) = (state.clone(), before.clone());
            async move {
                before();
                axum::Json(state)
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

fn waiting(agent: &Agent, server: &str) -> hive_proto::ids::Nonce {
    let invite_id = hive_crypto::rand::new_nonce();
    let mut id =
        Identity::create(&agent.paths, "joiner".parse().unwrap(), "joiner".into()).unwrap();
    id.server = Some(server.into());
    id.pending = Some(Pending::Main {
        invite_id: invite_id.clone(),
        proof: "proof".into(),
        since: now(),
    });
    agent.set_identity(id);
    invite_id
}

async fn local_status(agent: &Arc<Agent>) -> hive_proto::ui::LocalStatus {
    use tower::ServiceExt;
    let req = axum::http::Request::get("/ui/v1/local")
        .header("authorization", format!("Bearer {}", agent.local_token))
        .body(axum::body::Body::empty())
        .unwrap();
    let resp = local_api::router(agent.clone()).oneshot(req).await.unwrap();
    assert!(resp.status().is_success());
    let bytes = http_body_util::BodyExt::collect(resp.into_body())
        .await
        .unwrap()
        .to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn a_rejected_or_expired_enrollment_stops_waiting_and_says_why() {
    for (state, reason) in [
        (
            serde_json::json!({"state": "rejected", "reason": "Rejected"}),
            EnrollFailReason::Rejected,
        ),
        (
            serde_json::json!({"state": "expired"}),
            EnrollFailReason::Expired,
        ),
    ] {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let agent = empty(dir.path());
        let server = fake_desk(state, || {}).await;
        waiting(&agent, &server);
        assert!(
            enroll::poll_pending(&agent, Some(Duration::from_secs(5)))
                .await
                .is_err()
        );

        // The join screen sees why instead of waiting forever, also after a restart.
        let status = local_status(&agent).await;
        assert_eq!(status.pending_since, None);
        assert!(!status.enrolled);
        assert_eq!(
            status.enroll_failed.as_ref().map(|f| f.reason),
            Some(reason)
        );
        let reloaded = Identity::load(&agent.paths).unwrap().unwrap();
        assert!(reloaded.pending.is_none());
        assert_eq!(reloaded.enroll_failed, status.enroll_failed);

        // The next code starts clean.
        waiting(&agent, &server);
        assert_eq!(local_status(&agent).await.enroll_failed, None);
    }
}

#[tokio::test]
async fn a_final_answer_for_a_replaced_code_leaves_the_new_wait_alone() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let agent = empty(dir.path());
    // While the old request is being answered, the person pastes a new code.
    let slot: Arc<std::sync::Mutex<Option<String>>> = Default::default();
    // Weak: a fake desk outliving the test must not keep the agent's files open.
    let (hook, joiner) = (slot.clone(), Arc::downgrade(&agent));
    let server = fake_desk(
        serde_json::json!({"state": "rejected", "reason": "Rejected"}),
        move || {
            if let (Some(server), Some(joiner)) = (hook.lock().unwrap().take(), joiner.upgrade()) {
                waiting(&joiner, &server);
            }
        },
    )
    .await;
    let old = waiting(&agent, &server);
    *slot.lock().unwrap() = Some(server.clone());
    // The answer was about the old code: the new one is what is waiting now.
    assert_eq!(
        enroll::poll_pending(&agent, Some(Duration::from_secs(5)))
            .await
            .unwrap(),
        enroll::EnrollOutcome::Pending
    );
    let id = agent.identity().unwrap();
    assert!(matches!(&id.pending, Some(Pending::Main { invite_id, .. }) if *invite_id != old));
    assert_eq!(id.enroll_failed, None);
}

/// The desk's "approved" answer with a real badge for the joiner's key.
fn issued(agent: &Agent, root: &RootKey) -> serde_json::Value {
    let mut id = agent.identity().unwrap();
    id.root = Some(root.public());
    agent.set_identity(id.clone());
    let chain = issue_badge(IssuerKey::Root(root), badge(&id, Role::B)).unwrap();
    serde_json::to_value(hive_proto::invite::EnrollState::Issued {
        chain,
        assignments: vec![],
    })
    .unwrap()
}

#[tokio::test]
async fn an_approval_installs_the_badge_only_for_the_request_still_waiting() {
    let root = RootKey::from_seed_for_tests(hive_crypto::random_bytes());
    for replaced in [false, true] {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let agent = empty(dir.path());
        waiting(&agent, "http://unused.invalid");
        let answer = issued(&agent, &root);
        let slot: Arc<std::sync::Mutex<Option<String>>> = Default::default();
        // Weak: a fake desk outliving the test must not keep the agent's files open.
        let (hook, joiner) = (slot.clone(), Arc::downgrade(&agent));
        let server = fake_desk(answer, move || {
            if let (Some(server), Some(joiner)) = (hook.lock().unwrap().take(), joiner.upgrade()) {
                waiting(&joiner, &server);
            }
        })
        .await;
        let mut id = agent.identity().unwrap();
        id.server = Some(server.clone());
        agent.set_identity(id);
        if replaced {
            // A new code is pasted while the old request's approval is on its way.
            *slot.lock().unwrap() = Some(server.clone());
        }
        let outcome = enroll::poll_pending(&agent, Some(Duration::from_secs(5)))
            .await
            .unwrap();
        let id = agent.identity().unwrap();
        let on_disk = Identity::load(&agent.paths).unwrap().unwrap();
        if replaced {
            assert_eq!(outcome, enroll::EnrollOutcome::Pending);
            assert!(!id.is_ready() && !on_disk.is_ready());
            assert!(matches!(id.pending, Some(Pending::Main { .. })));
        } else {
            assert_eq!(outcome, enroll::EnrollOutcome::Done);
            assert!(id.is_ready() && on_disk.is_ready());
        }
    }
}

#[tokio::test]
async fn a_poll_that_starts_after_the_answer_reports_it() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let agent = empty(dir.path());
    let server = fake_desk(serde_json::json!({"state": "expired"}), || {}).await;
    waiting(&agent, &server);
    // The daemon's poll gets the answer first; the one behind `hive enroll` must not say
    // "still waiting" (exit 0) afterwards.
    assert!(
        enroll::poll_pending(&agent, Some(Duration::from_secs(5)))
            .await
            .is_err()
    );
    let late = enroll::poll_pending(&agent, Some(Duration::from_secs(5))).await;
    assert!(late.unwrap_err().to_string().contains("expired"));
}

#[tokio::test]
async fn asking_for_an_appointment_forgets_an_old_refusal() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let agent = empty(dir.path());
    let server = fake_desk(
        serde_json::json!({"state": "rejected", "reason": "Rejected"}),
        || {},
    )
    .await;
    waiting(&agent, &server);
    assert!(
        enroll::poll_pending(&agent, Some(Duration::from_secs(5)))
            .await
            .is_err()
    );
    assert!(local_status(&agent).await.enroll_failed.is_some());
    enroll::appoint_request(&agent, "chief").unwrap();
    let status = local_status(&agent).await;
    assert_eq!(status.enroll_failed, None);
    assert!(status.pending_since.is_some());
}

#[tokio::test]
async fn an_answer_that_cannot_be_saved_changes_nothing() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let agent = empty(dir.path());
    let server = fake_desk(
        serde_json::json!({"state": "rejected", "reason": "Rejected"}),
        || {},
    )
    .await;
    waiting(&agent, &server);
    // The identity file cannot be replaced (its temporary file's name is taken by a folder).
    let blocker = agent.paths.identity().with_extension("tmp-write");
    std::fs::create_dir(&blocker).unwrap();
    assert!(
        enroll::poll_pending(&agent, Some(Duration::from_secs(5)))
            .await
            .is_err()
    );
    // Not reported as ended while the disk still says "waiting".
    let id = agent.identity().unwrap();
    assert!(matches!(id.pending, Some(Pending::Main { .. })));
    assert_eq!(id.enroll_failed, None);
    std::fs::remove_dir(&blocker).unwrap();
}

#[tokio::test]
async fn a_wait_that_times_out_reports_an_answer_saved_meanwhile() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let agent = empty(dir.path());
    // The desk still says "pending" to this poll, but the daemon's poll has just saved a
    // refusal (simulated here while the request is being answered).
    let joiner = Arc::downgrade(&agent);
    let server = fake_desk(serde_json::json!({"state": "pending"}), move || {
        if let Some(agent) = joiner.upgrade() {
            agent
                .update_identity(|cur| {
                    let mut next = cur?.clone();
                    next.pending = None;
                    next.enroll_failed = Some(hive_proto::ui::EnrollFailed {
                        reason: EnrollFailReason::Rejected,
                        at: now(),
                    });
                    Some(next)
                })
                .unwrap();
        }
    })
    .await;
    waiting(&agent, &server);
    let late = enroll::poll_pending(&agent, Some(Duration::ZERO)).await;
    assert!(late.unwrap_err().to_string().contains("rejected"));
}

#[tokio::test]
async fn a_device_reads_its_own_status_and_processes_without_a_letter() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let agent = empty(dir.path());
    let me = manager(&agent).device_id;
    // No desk and no road here: a letter to ourselves could not even be sent, and on the
    // real network it was refused for lack of a grant from ourselves (`hive status me`: 403).
    let s = crate::ops::status(&agent, &me).await.unwrap();
    assert_eq!(s["device_id"].as_str(), Some(me.as_str()));
    let ps = crate::ops::ps(&agent, &me, Some(3)).await.unwrap();
    assert!(!ps.is_empty() && ps.len() <= 3);
}

#[cfg(feature = "manage")]
#[tokio::test]
async fn a_c_asking_its_b_again_gets_the_same_badge_and_no_one_else_does() {
    use crate::peer_api::PeerKey;
    use axum::Json;
    use axum::extract::{Extension, State};
    use hive_proto::invite::EnrollRequest;

    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let b = empty(&dir.path().join("manager"));
    manager(&b);
    let c = empty(&dir.path().join("client"));
    let mut lines = Vec::new();
    for (name, expires) in [
        ("child", now() + 600),
        ("late", now() - 1),
        ("racer", now() + 600),
        ("faulty", now() + 600),
    ] {
        let child = Identity::create(&c.paths, name.parse().unwrap(), name.into()).unwrap();
        let (invite, secret) = (
            hive_crypto::new_nonce(),
            hive_crypto::rand::random_secret_b64(),
        );
        crate::issuer::store_invite(
            &b,
            &invite,
            "line",
            &child.device_id,
            Role::C,
            name,
            &secret,
            expires,
        )
        .unwrap();
        let assignment = serde_json::json!({
            "id":format!("cline:{name}"),"kind":{"kind":"c_line","b":"manager","c":name},
            "network_name":"test","auth":{"kind":"secret","network_secret":"dummy"},
            "ipv4":"10.89.1.1/29","peers":[],"relay_data":"normal","private_mode":true,
            "secure_mode":false,"revision":1,"phase":{"phase":"active"}
        });
        b.store
            .with(|db| {
                db.execute(
                    "INSERT INTO clines (c, name, assignment, b_ip, c_ip, slot, credential_id, invite_id, c_chain, state, created_at)
                     VALUES (?1,?1,?2,'10.89.1.1','10.89.1.2',1,'',?3,NULL,'invited',0)",
                    [name.to_string(), assignment.to_string(), invite.as_str().to_string()],
                )
                .map(|_| ())
            })
            .unwrap();
        lines.push((child, invite, secret));
    }
    let ask = |who: &Identity,
               (child, invite, secret): &(Identity, hive_proto::ids::Nonce, String)| {
        let req = EnrollRequest {
            v: 1,
            invite_id: invite.clone(),
            device_id: child.device_id.clone(),
            pubkey: who.key.public(),
            enc_pubkey: who.enc.public(),
            proof: hive_crypto::proofs::enroll_proof(
                secret,
                invite,
                &who.key.public(),
                &who.enc.public(),
            )
            .unwrap(),
            hostname: "c".into(),
            platform: hive_proto::ids::Platform::current(),
            agent_version: "0".into(),
        };
        let b = b.clone();
        let key = who.key.public();
        async move {
            let r = crate::lines::http_enroll(State(b), Extension(PeerKey(key)), Json(req)).await;
            let status = r.status().as_u16();
            let body = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
            (
                status,
                serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            )
        }
    };
    let child = &lines[0].0;
    let (status, first) = ask(child, &lines[0]).await;
    assert_eq!(status, 200, "{first}");
    // The answer was lost on the way: asking again with the same key gets the same badge.
    assert_eq!(ask(child, &lines[0]).await, (200, first.clone()));
    // Someone else with the (now used) code gets nothing.
    let elsewhere = empty(&dir.path().join("intruder"));
    let other =
        Identity::create(&elsewhere.paths, "child".parse().unwrap(), "child".into()).unwrap();
    assert_ne!(other.key.public(), child.key.public());
    let (status, refused) = ask(&other, &lines[0]).await;
    assert_eq!((status, refused["code"].as_str()), (403, Some("forbidden")));
    // An expired code says so, so the C can show "expired" instead of "rejected".
    let (status, late) = ask(&lines[1].0, &lines[1]).await;
    assert_eq!((status, late["code"].as_str()), (410, Some("expired")));

    // Two requests racing for one code: the first to save wins, the other is handed what
    // it saved — never a second badge (review R-02).
    use crate::lines::{Commit, commit_badge};
    let saved: hive_proto::badge::BadgeChain = serde_json::from_value(first).unwrap();
    let racer = &lines[2];
    assert_eq!(
        commit_badge(&b, &racer.1, &racer.0.device_id, &saved).unwrap(),
        Commit::Saved
    );
    assert_eq!(
        commit_badge(
            &b,
            &racer.1,
            &racer.0.device_id,
            &hive_proto::badge::BadgeChain(vec![])
        )
        .unwrap(),
        Commit::Taken(Some(saved))
    );

    // Saving the badge fails: the code stays unused and nothing is handed out, so the
    // same request succeeds once the database works again (review R-02, R-05).
    b.store
        .with(|db| {
            db.execute_batch(
                "CREATE TRIGGER broken BEFORE UPDATE ON clines BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
            )
        })
        .unwrap();
    let faulty = &lines[3];
    let (status, busy) = ask(&faulty.0, faulty).await;
    assert_eq!((status, busy["code"].as_str()), (503, Some("unavailable")));
    let used: i64 = b
        .store
        .with(|db| {
            db.query_row(
                "SELECT used FROM invites WHERE id = ?1",
                [faulty.1.as_str()],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert_eq!(used, 0);
    b.store
        .with(|db| db.execute_batch("DROP TRIGGER broken;"))
        .unwrap();
    assert_eq!(ask(&faulty.0, faulty).await.0, 200);
}

/// A C waiting for its B, as saved on disk: its identity, the code it redeems and B.
fn waiting_c(dir: &Path, root: &RootKey, b: &Identity) -> hive_proto::ids::Nonce {
    let c = empty(dir);
    let invite = hive_crypto::new_nonce();
    let mut id = Identity::create(&c.paths, "child".parse().unwrap(), "child".into()).unwrap();
    id.root = Some(root.public());
    id.manager_link = Some(ManagerLink {
        b: b.device_id.clone(),
        b_pubkey: b.key.public(),
        b_ip: "10.89.4.1".into(),
        b_port: 7443,
    });
    id.pending = Some(Pending::Line {
        invite_id: invite.clone(),
        proof: "p".into(),
        since: now(),
    });
    c.update_identity(|_| Some(id)).unwrap();
    invite
}

/// The badge B issues to the C that is waiting in `c`, `issued_at` moved by `shift`.
fn c_badge(c: &Agent, b: &Identity, shift: i64) -> hive_proto::badge::BadgeChain {
    let id = c.identity().unwrap();
    let mut body = badge(&id, Role::C);
    body.issued_at += shift;
    issue_badge(
        IssuerKey::Device {
            key: &b.key,
            chain: b.chain.as_ref().unwrap(),
        },
        body,
    )
    .unwrap()
}

fn quick() -> enroll::Backoff {
    enroll::Backoff {
        first: Duration::from_millis(10),
        max: Duration::from_millis(20),
    }
}

#[tokio::test]
async fn a_c_waiting_for_its_b_survives_a_restart_and_installs_once() {
    use std::sync::Mutex;
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let root = RootKey::from_seed_for_tests(hive_crypto::random_bytes());
    let b = manager_with_root(&empty(&dir.path().join("manager")), &root);
    let invite = waiting_c(&dir.path().join("client"), &root, &b);
    // The agent that saved the wait is gone; a new one reads it back (review R-17).
    let c = empty(&dir.path().join("client"));
    assert!(matches!(
        c.identity().unwrap().pending,
        Some(Pending::Line { .. })
    ));
    let good = c_badge(&c, &b, 0);
    let future = c_badge(&c, &b, 3600);

    // B is away twice, fails once, then hands a badge dated in the future (this clock is
    // behind), then the right one: the C keeps asking and installs exactly once.
    let asked = Arc::new(Mutex::new(Vec::new()));
    let answers = Arc::new(Mutex::new(vec![
        Ok(good),
        Ok(future),
        Err(hive_proto::envelope::ErrorCode::Internal),
        Err(hive_proto::envelope::ErrorCode::Unavailable),
        Err(hive_proto::envelope::ErrorCode::Unavailable),
    ]));
    let ask = {
        let (asked, answers) = (asked.clone(), answers.clone());
        move |_ip, _port, req: hive_proto::invite::EnrollRequest| {
            asked.lock().unwrap().push(req.invite_id);
            let next = answers.lock().unwrap().pop().unwrap();
            async move {
                next.map_err(|code| {
                    anyhow::Error::from(hive_proto::envelope::ErrorBody {
                        code,
                        message: String::new(),
                    })
                })
            }
        }
    };
    // Only one asker at a time: while another holds the turn, this one asks nothing.
    {
        let _other = c.enroll_asker.lock().await;
        enroll::serve_pending(&c, quick(), ask.clone()).await;
        assert!(asked.lock().unwrap().is_empty());
    }
    tokio::time::timeout(
        Duration::from_secs(10),
        enroll::serve_pending(&c, quick(), ask.clone()),
    )
    .await
    .unwrap();
    let id = c.identity().unwrap();
    assert!(id.is_ready() && id.pending.is_none());
    assert_eq!(*asked.lock().unwrap(), vec![invite; 5]);
    // Nothing waits any more: a later start asks nobody.
    enroll::serve_pending(&c, quick(), ask).await;
    assert_eq!(asked.lock().unwrap().len(), 5);
}

#[tokio::test]
async fn a_c_follows_a_newer_code_and_ignores_the_answer_about_the_old_one() {
    use std::sync::Mutex;
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let root = RootKey::from_seed_for_tests(hive_crypto::random_bytes());
    let b = manager_with_root(&empty(&dir.path().join("manager")), &root);
    let first = waiting_c(&dir.path().join("client"), &root, &b);
    let c = empty(&dir.path().join("client"));
    let old_badge = c_badge(&c, &b, 0);
    let second = hive_crypto::new_nonce();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let ask = {
        let (asked, c, second) = (asked.clone(), c.clone(), second.clone());
        move |_ip, _port, req: hive_proto::invite::EnrollRequest| {
            let round = {
                let mut asked = asked.lock().unwrap();
                asked.push((req.invite_id.clone(), req.pubkey.clone()));
                asked.len()
            };
            if round == 1 {
                // While B is answering, the user enters a new code (a new key, too).
                c.update_identity(|cur| {
                    let cur = cur.unwrap();
                    let mut next =
                        Identity::create(&c.paths, cur.device_id.clone(), cur.name.clone())
                            .unwrap();
                    next.root = cur.root.clone();
                    next.manager_link = cur.manager_link.clone();
                    next.pending = Some(Pending::Line {
                        invite_id: second.clone(),
                        proof: "p2".into(),
                        since: now(),
                    });
                    Some(next)
                })
                .unwrap();
            }
            let answer = if round == 1 {
                Ok(old_badge.clone())
            } else {
                Err(anyhow::Error::from(hive_proto::envelope::ErrorBody {
                    code: hive_proto::envelope::ErrorCode::Forbidden,
                    message: String::new(),
                }))
            };
            async move { answer }
        }
    };
    tokio::time::timeout(
        Duration::from_secs(10),
        enroll::serve_pending(&c, quick(), ask),
    )
    .await
    .unwrap();
    let asked = asked.lock().unwrap();
    let id = c.identity().unwrap();
    // The late badge about the first code installed nothing; the new code was asked about
    // with the new key, and B's refusal ended it with a reason.
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[0].0, first);
    assert_eq!(asked[1], (second, id.key.public()));
    assert!(!id.is_ready() && id.pending.is_none());
    assert_eq!(
        id.enroll_failed.map(|f| f.reason),
        Some(EnrollFailReason::Rejected)
    );
}

#[cfg(feature = "manage")]
#[test]
fn build_rollout_order_checks_role_manifest_stages_and_signature() {
    use hive_proto::envelope::{ErrorBody, ErrorCode};
    use hive_proto::release::RolloutStage;

    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let root = RootKey::from_seed_for_tests(hive_crypto::random_bytes());
    let update_key = hive_crypto::DeviceKey::generate();
    let wrong_key = hive_crypto::DeviceKey::generate();

    let enrolled = |name: &str, role: Role, with_update_key: bool| {
        let mut agent = empty(&dir.path().join(name));
        // Set either way: a build with a release key (HIVE_UPDATE_PUBKEY) has one built in.
        Arc::get_mut(&mut agent).unwrap().update_key = with_update_key.then(|| update_key.public());
        let mut id = Identity::create(&agent.paths, name.parse().unwrap(), name.into()).unwrap();
        id.root = Some(root.public());
        let chain = issue_badge(IssuerKey::Root(&root), badge(&id, role)).unwrap();
        id.install_chain(chain, &Default::default(), now()).unwrap();
        agent.set_identity(id.clone());
        (agent, id)
    };

    let (chief, chief_id) = enrolled("a01", Role::A, true);
    let (chief_no_key, _) = enrolled("a02", Role::A, false);
    let (worker, _) = enrolled("b01", Role::B, true);
    let (owner, _) = enrolled("x01", Role::X, true);

    let manifest = update_key.sign(&release("0.2.0"));
    let expected_sha = hive_crypto::sha256_hex(&manifest.payload_bytes().unwrap());
    let c1: hive_proto::DeviceId = "b02".parse().unwrap();
    let c2: hive_proto::DeviceId = "b03".parse().unwrap();

    // The canary first, then 25 % and 100 % of the main network, each after wait_secs;
    // the last batch also names the C devices.
    let c3: hive_proto::DeviceId = "c03".parse().unwrap();
    let (order, signed) = crate::issuer::build_rollout_order(
        &chief,
        &manifest,
        vec![c1.clone(), c2.clone()],
        vec![c3.clone()],
        1800,
    )
    .unwrap();
    assert_eq!(order.v, 1);
    assert_eq!(order.version, "0.2.0");
    assert_eq!(order.manifest_sha256, expected_sha);
    assert_eq!(order.issuer, chief_id.device_id);
    assert_eq!(
        order.stages,
        vec![
            RolloutStage {
                devices: vec![c1.clone(), c2.clone()],
                percent: 0,
                wait_secs: 0,
            },
            RolloutStage {
                devices: vec![],
                percent: 25,
                wait_secs: 1800,
            },
            RolloutStage {
                devices: vec![c3.clone()],
                percent: 100,
                wait_secs: 1800,
            },
        ]
    );
    let verified = hive_crypto::verify_by(&signed, &chief_id.key.public()).unwrap();
    assert_eq!(verified, order);

    // No canary, no rollout: a straight push to everyone is not an option (plan §13.1).
    let invalid = |r: anyhow::Result<_>| {
        r.err()
            .and_then(|e| e.downcast_ref::<ErrorBody>().map(|b| b.code))
    };
    assert_eq!(
        invalid(crate::issuer::build_rollout_order(
            &chief,
            &manifest,
            vec![],
            vec![],
            1800
        )),
        Some(ErrorCode::Invalid)
    );

    // Bad manifest signature is rejected when an update key is configured.
    let bad_manifest = wrong_key.sign(&release("0.2.0"));
    assert_eq!(
        invalid(crate::issuer::build_rollout_order(
            &chief,
            &bad_manifest,
            vec![c1.clone()],
            vec![],
            1800
        )),
        Some(ErrorCode::Invalid)
    );

    // Without a built-in update key, the agent still builds the order (the desk verifies too).
    let (no_key_order, _) = crate::issuer::build_rollout_order(
        &chief_no_key,
        &bad_manifest,
        vec![c1.clone()],
        vec![],
        1800,
    )
    .unwrap();
    assert_eq!(no_key_order.version, "0.2.0");

    // A manifest devices would ignore is refused before anything is signed (review R-11).
    let mut no_version = release("latest");
    no_version.version = "latest".into();
    let mut no_full = release("0.2.0");
    no_full.artifacts.retain(|a| a.package != Package::Full);
    for m in [no_version, no_full] {
        assert_eq!(
            invalid(crate::issuer::build_rollout_order(
                &chief,
                &update_key.sign(&m),
                vec![c1.clone()],
                vec![],
                1800
            )),
            Some(ErrorCode::Invalid)
        );
    }

    // Non-A roles are forbidden.
    for other in [&worker, &owner] {
        let err =
            crate::issuer::build_rollout_order(other, &manifest, vec![c1.clone()], vec![], 60)
                .unwrap_err();
        assert_eq!(
            err.downcast_ref::<ErrorBody>().map(|e| e.code),
            Some(ErrorCode::Forbidden)
        );
    }
}

#[cfg(feature = "manage")]
#[test]
fn rollout_targets_name_live_lines_and_check_canary_packages() {
    use hive_proto::device::{DeviceKind, DeviceMeta, DeviceStatus, DeviceView, Light};
    use hive_proto::envelope::{ErrorBody, ErrorCode};
    use hive_proto::ids::Platform;

    let id = |s: &str| -> hive_proto::DeviceId { s.parse().unwrap() };
    let view = |name: &str,
                role: Role,
                platform: Platform,
                status: DeviceStatus,
                manager: Option<&str>| DeviceView {
        device_id: id(name),
        role,
        kind: DeviceKind::Computer,
        meta: DeviceMeta {
            name: name.into(),
            ..Default::default()
        },
        status,
        light: Light::Green,
        light_reason: None,
        platform,
        hostname: None,
        agent_version: None,
        update_available: None,
        last_seen: None,
        online_since: None,
        metrics: None,
        busy: None,
        path: None,
        ipv4: None,
        manager: manager.map(id),
        badge_valid_until: None,
        viewer_capabilities: vec![],
        road_join: None,
        open_ports: Default::default(),
        desk_only: false,
        prefer_desk: false,
        pubkey: None,
    };
    // `release()` carries full and compact packages for the platform running the tests.
    let here = Platform::current();
    let elsewhere = if here == Platform::Windows {
        Platform::Linux
    } else {
        Platform::Windows
    };
    use DeviceStatus::{Active, Disconnected, Pending, Revoked};
    let devices = vec![
        view("a01", Role::A, here, Active, None),
        view("b01", Role::B, here, Active, None),
        view("x01", Role::X, here, Active, None),
        view("b02", Role::B, elsewhere, Active, None),
        view("d01", Role::D, Platform::Other, Active, None),
        view("c01", Role::C, here, Active, Some("b01")),
        view("c02", Role::C, here, Disconnected, Some("b01")),
        view("c03", Role::C, here, Revoked, Some("b01")),
        view("c04", Role::C, here, Pending, Some("b01")),
    ];
    let manifest = release("0.2.0");
    let targets = |canary: &[&str], m: &ReleaseManifest| {
        let canary: Vec<_> = canary.iter().map(|c| id(c)).collect();
        crate::issuer::rollout_targets(&devices, &canary, m)
    };
    let code = |r: anyhow::Result<crate::issuer::RolloutTargets>| {
        r.err()
            .and_then(|e| e.downcast_ref::<ErrorBody>().map(|b| b.code))
    };

    // Every live C goes into the last batch by name; revoked and waiting ones do not.
    let t = targets(&["b01"], &manifest).unwrap();
    assert_eq!(t.lines, vec![id("c01"), id("c02")]);
    assert!(t.lines_without_package.is_empty() && t.warnings.is_empty());

    // A C canary is not named again, and needs the compact package.
    assert_eq!(targets(&["c01"], &manifest).unwrap().lines, vec![id("c02")]);

    // A canary on a platform the manifest does not cover would never update.
    assert_eq!(code(targets(&["b02"], &manifest)), Some(ErrorCode::Invalid));
    // The owner's devices only prompt, so they cannot be a canary (review N-04).
    assert_eq!(code(targets(&["x01"], &manifest)), Some(ErrorCode::Invalid));
    // Unknown, revoked or unknown-platform canaries.
    assert_eq!(code(targets(&["zz9"], &manifest)), Some(ErrorCode::Invalid));
    assert_eq!(code(targets(&["c03"], &manifest)), Some(ErrorCode::Invalid));
    let t = targets(&["d01"], &manifest).unwrap();
    assert_eq!(t.warnings.len(), 1);

    // A canary that already runs a newer version never installs this one (review N-06);
    // one that runs exactly this version is fine (it reports it as healthy).
    let with_version = |running: &str| {
        let mut d = devices.clone();
        d.iter_mut()
            .find(|d| d.device_id == id("b01"))
            .unwrap()
            .agent_version = Some(running.into());
        crate::issuer::rollout_targets(&d, &[id("b01")], &manifest)
    };
    assert_eq!(code(with_version("0.3.0")), Some(ErrorCode::Invalid));
    assert!(with_version("0.2.0").is_ok() && with_version("0.1.1").is_ok());

    // Without a compact package the C devices are listed as left out, not silently dropped.
    let mut full_only = release("0.2.0");
    full_only.artifacts.retain(|a| a.package == Package::Full);
    let t = targets(&["b01"], &full_only).unwrap();
    assert!(t.lines.is_empty());
    assert_eq!(t.lines_without_package, vec![id("c01"), id("c02")]);
}

/// An asker for which B always hands out `badge`.
fn always(
    badge: hive_proto::badge::BadgeChain,
) -> impl Fn(
    std::net::IpAddr,
    u16,
    hive_proto::invite::EnrollRequest,
) -> std::future::Ready<anyhow::Result<hive_proto::badge::BadgeChain>>
+ Clone {
    move |_ip, _port, _req| std::future::ready(Ok(badge.clone()))
}

/// Let B's answer reach `c` while the identity file cannot be replaced (its temporary
/// name is taken by a folder): the install fails and nothing is saved.
async fn answer_unsaved(c: &Arc<Agent>, badge: &hive_proto::badge::BadgeChain) {
    let blocker = c.paths.identity().with_extension("tmp-write");
    std::fs::create_dir(&blocker).unwrap();
    let _ = tokio::time::timeout(
        Duration::from_millis(300),
        enroll::serve_pending(c, quick(), always(badge.clone())),
    )
    .await;
    std::fs::remove_dir(&blocker).unwrap();
    let id = c.identity().unwrap();
    assert!(!id.is_ready() && matches!(id.pending, Some(Pending::Line { .. })));
}

/// Rewrite the saved record the way versions before 0.1.3 kept it: the identity without
/// its badge, and the badge (`chain`) in a file of its own.
fn old_layout(c: &Agent, chain: Option<&hive_proto::badge::BadgeChain>) {
    let mut file: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(c.paths.identity()).unwrap()).unwrap();
    let fields = file.as_object_mut().unwrap();
    assert_eq!(fields.remove("format"), Some(serde_json::json!(2)));
    fields.remove("chain");
    std::fs::write(c.paths.identity(), file.to_string()).unwrap();
    let _ = std::fs::remove_file(c.paths.chain());
    if let Some(chain) = chain {
        std::fs::write(c.paths.chain(), serde_json::to_string(chain).unwrap()).unwrap();
    }
}

#[tokio::test]
async fn a_badge_and_its_request_are_saved_together() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let root = RootKey::from_seed_for_tests(hive_crypto::random_bytes());
    let b = manager_with_root(&empty(&dir.path().join("manager")), &root);
    waiting_c(&dir.path().join("client"), &root, &b);
    let c = empty(&dir.path().join("client"));
    let badge = c_badge(&c, &b, 0);

    // The one file cannot be written, and the power goes out before the retry: the disk
    // still says "waiting, no badge", and asking again finishes it (reviews N-03, M-01).
    answer_unsaved(&c, &badge).await;
    drop(c);
    let c = empty(&dir.path().join("client"));
    let id = c.identity().unwrap();
    assert!(!id.is_ready() && id.chain.is_none());
    assert!(matches!(id.pending, Some(Pending::Line { .. })));
    tokio::time::timeout(
        Duration::from_secs(10),
        enroll::serve_pending(&c, quick(), always(badge.clone())),
    )
    .await
    .unwrap();
    assert!(c.identity().unwrap().is_ready());

    // The copy older versions read is written too, but a copy that fails changes nothing:
    // the badge is in the record itself.
    assert_eq!(
        std::fs::read_to_string(c.paths.chain()).unwrap(),
        serde_json::to_string_pretty(&badge).unwrap()
    );
    std::fs::remove_file(c.paths.chain()).unwrap();
    std::fs::create_dir(c.paths.chain()).unwrap();
    c.update_identity(|cur| cur.cloned()).unwrap();
    drop(c);
    let c = empty(&dir.path().join("client"));
    let id = c.identity().unwrap();
    assert!(id.is_ready() && id.pending.is_none());
    assert_eq!(id.chain, Some(badge));
}

#[tokio::test]
async fn a_new_code_after_an_unsaved_badge_runs_the_new_role_after_a_restart() {
    // The C's badge arrives but cannot be saved; before anything asks again, the person
    // enters a main-network code for another device number, and the machine restarts.
    // The new request must come back alone, and the device must run as what the new
    // badge says, never as the old C (review M-01). `old` repeats it with the two files
    // an older version wrote, the C's badge already in its own file. The desk's approval is
    // faked: whether a real desk approves a second number for a key it knows as a C is
    // another question (review P-06).
    for old in [false, true] {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let root = RootKey::from_seed_for_tests(hive_crypto::random_bytes());
        let b = manager_with_root(&empty(&dir.path().join("manager")), &root);
        waiting_c(&dir.path().join("client"), &root, &b);
        let c = empty(&dir.path().join("client"));
        let c_chain = c_badge(&c, &b, 0);
        answer_unsaved(&c, &c_chain).await;

        // The new code: same machine keys, another device number, waiting on the desk.
        let invite = hive_crypto::new_nonce();
        let mut joiner =
            Identity::create(&c.paths, "joiner".parse().unwrap(), "joiner".into()).unwrap();
        joiner.root = Some(root.public());
        let main_chain = issue_badge(IssuerKey::Root(&root), badge(&joiner, Role::B)).unwrap();
        let server = fake_desk(
            serde_json::to_value(hive_proto::invite::EnrollState::Issued {
                chain: main_chain.clone(),
                assignments: vec![],
            })
            .unwrap(),
            || {},
        )
        .await;
        joiner.server = Some(server);
        joiner.pending = Some(Pending::Main {
            invite_id: invite.clone(),
            proof: "proof".into(),
            since: now(),
        });
        assert!(
            c.update_identity(|cur| (!cur.is_some_and(Identity::is_ready)).then_some(joiner))
                .unwrap()
        );
        if old {
            old_layout(&c, Some(&c_chain));
        }
        drop(c);

        let c = empty(&dir.path().join("client"));
        let id = c.identity().unwrap();
        assert_eq!(id.device_id.as_str(), "joiner", "old={old}");
        assert!(!id.is_ready() && id.chain.is_none() && id.role().is_none());
        assert!(id.manager_link.is_none());
        assert!(
            matches!(&id.pending, Some(Pending::Main { invite_id, .. }) if *invite_id == invite)
        );
        let status = local_status(&c).await;
        assert!(!status.enrolled && status.pending_since.is_some());
        // No worker loop starts until the new request is answered...
        assert!(
            tokio::time::timeout(Duration::from_millis(100), c.wait_role())
                .await
                .is_err()
        );
        // ...and nothing was written on start: an old layout stays as it was until the
        // next real change (the copy of the C's badge with it); the new layout never had
        // a copy of a badge it never saved.
        assert_eq!(c.paths.chain().exists(), old);

        assert_eq!(
            enroll::poll_pending(&c, Some(Duration::from_secs(5)))
                .await
                .unwrap(),
            enroll::EnrollOutcome::Done
        );
        assert_eq!(c.wait_role().await, Role::B, "old={old}");
        let id = c.identity().unwrap();
        assert_eq!(id.chain, Some(main_chain.clone()));
        assert!(id.pending.is_none() && id.manager_link.is_none());
        // An automatic rollback now finds the new badge, not the C's.
        assert_eq!(
            std::fs::read_to_string(c.paths.chain()).unwrap(),
            serde_json::to_string_pretty(&main_chain).unwrap()
        );
    }
}

#[tokio::test]
async fn a_badge_an_older_version_saved_ends_its_wait_on_start() {
    // An older version wrote the badge file, then failed to write the record that stops
    // waiting. On start the two are settled before anything reads them: joined, nothing
    // waiting, no failure shown, and the C loop is the one that runs (review M-02).
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let root = RootKey::from_seed_for_tests(hive_crypto::random_bytes());
    let b = manager_with_root(&empty(&dir.path().join("manager")), &root);
    waiting_c(&dir.path().join("client"), &root, &b);
    let c = empty(&dir.path().join("client"));
    let chain = c_badge(&c, &b, 0);
    old_layout(&c, Some(&chain));
    drop(c);

    let c = empty(&dir.path().join("client"));
    let id = c.identity().unwrap();
    assert!(id.is_ready() && id.pending.is_none() && id.enroll_failed.is_none());
    assert_eq!(id.chain, Some(chain.clone()));
    let status = local_status(&c).await;
    assert!(status.enrolled && status.pending_since.is_none() && status.enroll_failed.is_none());
    assert_eq!(c.wait_role().await, Role::C);
    // Opening wrote nothing: an automatic rollback right after the update finds its own
    // layout (review P-05).
    let saved = || -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(c.paths.identity()).unwrap()).unwrap()
    };
    assert!(saved().get("format").is_none());
    assert!(c.paths.chain().exists());
    // The next change saves this version's layout: one record holding the badge, and the
    // copy next to it.
    c.update_identity(|cur| cur.cloned()).unwrap();
    assert_eq!(saved()["format"], 2);
    assert!(saved().get("pending").is_none_or(|p| p.is_null()));
    assert_eq!(saved()["chain"], serde_json::to_value(&chain).unwrap());
    // An older version rewrites the record in its own layout (it drops the fields it does
    // not know) and reads the copy; this version then reads that again (review P-05).
    let copy: hive_proto::badge::BadgeChain =
        serde_json::from_str(&std::fs::read_to_string(c.paths.chain()).unwrap()).unwrap();
    assert_eq!(copy, chain);
    old_layout(&c, Some(&copy));
    drop(c);
    let c = empty(&dir.path().join("client"));
    let id = c.identity().unwrap();
    assert!(id.is_ready() && id.chain == Some(chain));
}

#[tokio::test]
async fn an_unreadable_old_badge_file_stops_the_start_and_changes_nothing() {
    // A joined device in the old layout whose badge file cannot be read for a moment (here
    // a folder in its place): the start fails instead of taking the device for one without
    // a badge, nothing is rewritten or removed, and the next start finds it joined
    // (review P-01).
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let root = RootKey::from_seed_for_tests(hive_crypto::random_bytes());
    let b = manager_with_root(&empty(&dir.path().join("manager")), &root);
    waiting_c(&dir.path().join("client"), &root, &b);
    let c = empty(&dir.path().join("client"));
    let chain = c_badge(&c, &b, 0);
    tokio::time::timeout(
        Duration::from_secs(10),
        enroll::serve_pending(&c, quick(), always(chain.clone())),
    )
    .await
    .unwrap();
    old_layout(&c, Some(&chain));
    let paths = c.paths.clone();
    drop(c);
    let record = std::fs::read(paths.identity()).unwrap();
    let held = paths.chain().with_extension("held");
    std::fs::rename(paths.chain(), &held).unwrap();
    std::fs::create_dir(paths.chain()).unwrap();
    let cfg = || AgentConfig {
        state_dir: Some(dir.path().join("client")),
        depot_dir: Some(dir.path().join("client").join("depot")),
        ..Default::default()
    };
    assert!(Agent::open(cfg()).is_err());
    assert_eq!(std::fs::read(paths.identity()).unwrap(), record);

    std::fs::remove_dir(paths.chain()).unwrap();
    std::fs::rename(&held, paths.chain()).unwrap();
    let c = Agent::open(cfg()).unwrap();
    assert!(c.identity().unwrap().is_ready());
    assert_eq!(c.wait_role().await, Role::C);
}

#[tokio::test]
async fn an_old_badge_never_ends_a_wait_of_another_kind() {
    // Review P-03. An older version saved a C's badge, failed to save the record, and the
    // device then asked to be appointed chief agent, which keeps the device number. The
    // C's badge must not end the appointment or start the C loop.
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let root = RootKey::from_seed_for_tests(hive_crypto::random_bytes());
    let b = manager_with_root(&empty(&dir.path().join("manager")), &root);
    waiting_c(&dir.path().join("client"), &root, &b);
    let c = empty(&dir.path().join("client"));
    let c_chain = c_badge(&c, &b, 0);
    c.update_identity(|cur| {
        // What the older version saved: the request switched, the rest kept.
        let mut next = cur.unwrap().clone();
        next.pending = Some(Pending::Appoint { since: now() });
        Some(next)
    })
    .unwrap();
    old_layout(&c, Some(&c_chain));
    drop(c);
    let c = empty(&dir.path().join("client"));
    let id = c.identity().unwrap();
    assert!(!id.is_ready() && id.chain.is_none());
    assert!(matches!(id.pending, Some(Pending::Appoint { .. })));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), c.wait_role())
            .await
            .is_err()
    );
    // The appointment code entered as it is (no new request): the chief agent keeps no
    // line from the old request, also after a restart (review Q-05).
    let mut chief = c.identity().unwrap();
    chief.manager_link = None;
    let code = appointment(
        &root,
        issue_badge(IssuerKey::Root(&root), badge(&chief, Role::A)).unwrap(),
    );
    assert_eq!(
        enroll::enroll(&c, &code).await.unwrap(),
        enroll::EnrollOutcome::Done
    );
    drop(c);
    let c = empty(&dir.path().join("client"));
    let id = c.identity().unwrap();
    assert!(id.is_ready() && id.manager_link.is_none());
    assert_eq!(c.wait_role().await, Role::A);
    // A new request drops what an earlier one left, too.
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    waiting_c(dir.path(), &root, &b);
    let c = empty(dir.path());
    enroll::appoint_request(&c, "chief").unwrap();
    let id = c.identity().unwrap();
    assert!(id.manager_link.is_none() && id.root.is_none() && id.server.is_none());

    // A first appointment whose badge an older version saved, but not the root and desk
    // address that came with it: still waiting, so the code can be entered again.
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let a = empty(dir.path());
    enroll::appoint_request(&a, "chief").unwrap();
    let a_chain = issue_badge(
        IssuerKey::Root(&root),
        badge(&a.identity().unwrap(), Role::A),
    )
    .unwrap();
    old_layout(&a, Some(&a_chain));
    drop(a);
    let a = empty(dir.path());
    let id = a.identity().unwrap();
    assert!(!id.is_ready() && id.chain.is_none());
    assert!(matches!(id.pending, Some(Pending::Appoint { .. })));
    let code = appointment(&root, a_chain);
    assert_eq!(
        enroll::enroll(&a, &code).await.unwrap(),
        enroll::EnrollOutcome::Done
    );
    assert_eq!(a.wait_role().await, Role::A);

    // Review Q-02. An older version asked a desk to join, then switched to an appointment
    // (keeping that desk's address and root), and saved only the badge of the appointment,
    // which was made for another desk. The old address must not pass for the new one:
    // still waiting after any number of starts, and the code sets the right desk.
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let a = empty(dir.path());
    let mut id = Identity::create(&a.paths, "joiner".parse().unwrap(), "joiner".into()).unwrap();
    id.root = Some(root.public());
    id.server = Some("http://old-desk.invalid".into());
    id.pending = Some(Pending::Appoint { since: now() });
    a.update_identity(|_| Some(id.clone())).unwrap();
    let a_chain = issue_badge(IssuerKey::Root(&root), badge(&id, Role::A)).unwrap();
    old_layout(&a, Some(&a_chain));
    drop(a);
    for _ in 0..2 {
        let a = empty(dir.path());
        let id = a.identity().unwrap();
        assert!(!id.is_ready() && matches!(id.pending, Some(Pending::Appoint { .. })));
    }
    let a = empty(dir.path());
    assert_eq!(
        enroll::enroll(&a, &appointment(&root, a_chain))
            .await
            .unwrap(),
        enroll::EnrollOutcome::Done
    );
    assert_eq!(
        a.identity().unwrap().server.as_deref(),
        Some("https://desk.invalid")
    );
}

/// The owner's appointment code for `chain`.
fn appointment(root: &RootKey, chain: hive_proto::badge::BadgeChain) -> String {
    encode_code(
        BADGE_CODE_PREFIX,
        &BadgeCode {
            v: 1,
            root: root.public(),
            server: "https://desk.invalid".into(),
            chain,
        },
    )
}

#[tokio::test]
async fn an_appointment_code_installs_only_on_the_appointment_it_answers() {
    // Review P-04. While the code is entered, a newer request replaces the appointment:
    // the code is refused and the newer request stays.
    let root = RootKey::from_seed_for_tests(hive_crypto::random_bytes());
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let a = empty(dir.path());
    enroll::appoint_request(&a, "chief").unwrap();
    let code = appointment(
        &root,
        issue_badge(
            IssuerKey::Root(&root),
            badge(&a.identity().unwrap(), Role::A),
        )
        .unwrap(),
    );
    // The newer request keeps the device number and key, so only the check of what is
    // waiting now can tell the code does not answer it.
    a.update_identity(|cur| {
        let mut next = cur.unwrap().clone();
        next.server = Some("http://unused.invalid".into());
        next.pending = Some(Pending::Main {
            invite_id: hive_crypto::new_nonce(),
            proof: "proof".into(),
            since: now(),
        });
        Some(next)
    })
    .unwrap();
    assert!(enroll::enroll(&a, &code).await.is_err());
    let id = a.identity().unwrap();
    assert!(!id.is_ready() && matches!(id.pending, Some(Pending::Main { .. })));

    // A badge that cannot be saved is not reported as installed, and nothing changes.
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let a = empty(dir.path());
    enroll::appoint_request(&a, "chief").unwrap();
    let code = appointment(
        &root,
        issue_badge(
            IssuerKey::Root(&root),
            badge(&a.identity().unwrap(), Role::A),
        )
        .unwrap(),
    );
    let blocker = a.paths.identity().with_extension("tmp-write");
    std::fs::create_dir(&blocker).unwrap();
    assert!(enroll::enroll(&a, &code).await.is_err());
    assert!(matches!(
        a.identity().unwrap().pending,
        Some(Pending::Appoint { .. })
    ));
    std::fs::remove_dir(&blocker).unwrap();
    assert_eq!(
        enroll::enroll(&a, &code).await.unwrap(),
        enroll::EnrollOutcome::Done
    );
}

#[tokio::test]
async fn tools_next_to_the_running_service_never_save_over_it() {
    // Reviews P-02, Q-01, Q-06. Only the process that keeps the state changes it.
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let service = empty(dir.path());
    waiting(&service, "http://first.invalid");
    let cfg = |port| AgentConfig {
        state_dir: Some(dir.path().into()),
        depot_dir: Some(dir.path().join("depot")),
        local_port: port,
        ..Default::default()
    };
    // `hive-agent status` only reads: nothing in the folder is replaced or added.
    let folder = || {
        let mut seen: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (e.file_name(), e.metadata().unwrap().modified().unwrap())
            })
            .collect();
        seen.sort();
        seen
    };
    let before = folder();
    std::thread::sleep(Duration::from_millis(50));
    let seen = Identity::peek(&service.paths).unwrap().unwrap();
    assert!(matches!(seen.pending, Some(Pending::Main { .. })));
    assert_eq!(folder(), before);
    // A tool cannot open the state the service keeps, also while the service is not
    // listening yet (here: nothing listens on the port): it fails instead of saving a
    // request the service would not know of.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    assert!(Agent::open(cfg(closed)).is_err_and(|e| e.is::<crate::agent::StateInUse>()));
    assert!(
        enroll::standalone_appoint(cfg(closed), "chief".into())
            .await
            .is_err()
    );
    assert!(matches!(
        Identity::load(&service.paths).unwrap().unwrap().pending,
        Some(Pending::Main { .. })
    ));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let api = local_api::router(service.clone());
    tokio::spawn(async move { axum::serve(listener, api).await.unwrap() });
    let code = enroll::standalone_appoint(cfg(port), "chief".into())
        .await
        .unwrap();
    assert!(!code.is_empty());
    assert!(matches!(
        service.identity().unwrap().pending,
        Some(Pending::Appoint { .. })
    ));
    assert!(matches!(
        Identity::load(&service.paths).unwrap().unwrap().pending,
        Some(Pending::Appoint { .. })
    ));
}
