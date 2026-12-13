use std::path::Path;
use std::sync::Arc;

use hive_crypto::RootKey;
use hive_crypto::issue::{IssuerKey, issue_badge};
use hive_proto::Role;
use hive_proto::badge::{BadgeBody, HolderKind, Issuer, default_validity_secs};
use hive_proto::invite::{BADGE_CODE_PREFIX, BadgeCode};
use hive_proto::signed::encode_code;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;

use crate::agent::Agent;
use crate::config::AgentConfig;
use crate::identity::{Identity, ManagerLink};
use crate::{cside, enroll, local_api, now};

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
    let agent = empty(dir.path());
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
    let (client, server) = tokio::io::duplex(8192);
    let api = TowerToHyperService::new(local_api::router(agent.clone()));
    tokio::spawn(async move {
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(server), api)
            .await
            .unwrap();
    });
    assert!(agent.identity().is_none());
    assert_eq!(
        enroll::live(client, &agent.local_token, code)
            .await
            .unwrap(),
        enroll::EnrollOutcome::Done
    );
    assert_eq!(agent.me().unwrap().1.role, Role::A);
}

fn manager(agent: &Agent) -> Identity {
    let root = RootKey::from_seed_for_tests(hive_crypto::random_bytes());
    let mut b =
        Identity::create(&agent.paths, "manager".parse().unwrap(), "manager".into()).unwrap();
    b.root = Some(root.public());
    let chain = issue_badge(IssuerKey::Root(&root), badge(&b, Role::B)).unwrap();
    b.install_chain(chain, &Default::default(), now()).unwrap();
    agent.set_identity(b.clone());
    b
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
