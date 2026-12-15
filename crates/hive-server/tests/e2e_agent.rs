mod common;

use common::MockRoadAdmin;
use hive_agent::{
    agent::Agent,
    config::{AgentConfig, NoTun},
    enroll::{self, EnrollOutcome},
    issuer, now, ops, requests,
};
use hive_crypto::{
    RootKey,
    issue::{IssuerKey, issue_badge},
    new_serial, random_bytes,
};
use hive_proto::{
    Role,
    badge::{BadgeBody, HolderKind, Issuer, default_validity_secs},
    exec::ExecParams,
    files::Folder,
    grant::{ApprovalDecision, RequestKind},
    invite::{APPOINT_REQUEST_PREFIX, AppointRequest, BADGE_CODE_PREFIX, BadgeCode},
    policy::Capability,
    signed::{decode_code, encode_code},
    ui::InboxState,
};
use hive_server::{Config, RoadAdmin};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    time::{sleep, timeout},
};

async fn wait_for(label: &str, ready: impl Fn() -> bool) {
    timeout(Duration::from_secs(10), async {
        while !ready() {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {label}"));
}

fn agents(dir: &Path) -> [Arc<Agent>; 2] {
    // Reserve all four ports together so none can be assigned twice.
    let sockets = [(); 4].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    let [al, ap, bl, bp] = sockets.each_ref().map(|s| s.local_addr().unwrap().port());
    let empty = dir.join("empty");
    std::fs::create_dir(&empty).unwrap();
    [("a", al, ap), ("b", bl, bp)].map(|(name, local_port, peer_port)| {
        let state = dir.join(name);
        Agent::open(AgentConfig {
            depot_dir: Some(state.join("depot")),
            state_dir: Some(state),
            easytier_dir: Some(empty.clone()),
            no_tun: NoTun::Always,
            local_port,
            peer_port,
            ..Default::default()
        })
        .unwrap()
    })
}

async fn appoint(a: &Arc<Agent>, server: String, root: &RootKey) {
    let request = enroll::appoint_request(a, "A1").unwrap();
    let req: AppointRequest = decode_code(APPOINT_REQUEST_PREFIX, &request).unwrap();
    let badge = BadgeBody {
        v: req.v,
        device_id: req.device_id,
        name: req.name,
        role: Role::A,
        manager: None,
        holder: HolderKind::Agent,
        pubkey: req.pubkey,
        enc_pubkey: Some(req.enc_pubkey),
        issuer: Issuer::Root,
        issued_at: now(),
        valid_until: now() + default_validity_secs(Role::A),
        serial: new_serial(),
    };
    let code = BadgeCode {
        v: 1,
        server,
        root: root.public(),
        chain: issue_badge(IssuerKey::Root(root), badge).unwrap(),
    };
    let encoded = encode_code(BADGE_CODE_PREFIX, &code);
    assert!(matches!(
        enroll::enroll(a, &encoded).await,
        Ok(EnrollOutcome::Done)
    ));
}

fn echo() -> ExecParams {
    ExecParams {
        script: Some("echo hi".into()),
        argv: vec![],
        cwd: None,
        env: vec![],
        timeout_secs: Some(10),
        stdin: None,
    }
}

async fn exercise(dir: &Path) {
    let root = RootKey::from_seed_for_tests(random_bytes());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let config = Config::init(
        dir.join("desk"),
        format!("https://{addr}").parse().unwrap(),
        root.public(),
    )
    .await
    .unwrap();
    let road = Arc::new(MockRoadAdmin::default());
    let desk = tokio::spawn(hive_server::serve(listener, config, road.clone()));
    let [a, b] = agents(dir);
    appoint(&a, format!("http://{addr}"), &root).await;
    let a_id = a.identity().unwrap().device_id;
    let admin = tokio::spawn(hive_agent::run(a.clone()));
    wait_for("A welcome", || a.desk.is_connected()).await;
    let code = issuer::create_invite(&a, Role::B, "B1", 3600)
        .await
        .unwrap();
    let outcome = timeout(Duration::from_secs(30), enroll::enroll(&b, &code)).await;
    assert!(
        matches!(outcome, Ok(Ok(EnrollOutcome::Done))),
        "B was not automatically enrolled"
    );
    let b_id = b.identity().unwrap().device_id;
    let worker = tokio::spawn(hive_agent::run(b.clone()));
    wait_for("B welcome and directory", || {
        b.desk.is_connected()
            && a.directory.get(&b_id).is_some()
            && b.directory.get(&a_id).is_some()
    })
    .await;
    assert_eq!(road.0.lock().unwrap().len(), 1);

    // Missing binaries alone don't prevent a direct TCP attempt at the assigned IP.
    a.road.stop().await;
    b.road.stop().await;
    assert!(a.road.is_stopped() && b.road.is_stopped());
    let status = ops::status(&b, &a_id).await.unwrap();
    assert_eq!(status["device_id"], a_id.as_str());
    let processes = ops::ps(&b, &a_id, Some(5)).await.unwrap();
    assert!((1..=5).contains(&processes.len()));
    let file = b"sealed\0roundtrip";
    ops::put(
        &b,
        &a_id,
        Folder::Public,
        "sample.bin".into(),
        file.to_vec(),
    )
    .await
    .unwrap();
    let bytes = ops::get(&b, &a_id, Folder::Public, "sample.bin".into())
        .await
        .unwrap();
    assert_eq!(bytes, file);

    let denied = ops::exec(&b, &a_id, echo(), |_| {}).await.unwrap_err();
    assert!(denied.to_string().contains("NeedsGrant"));
    let request = requests::submit_request(
        &b,
        &a_id,
        RequestKind::Access {
            scopes: vec![Capability::Exec],
            ttl_secs: 300,
        },
        "local test".into(),
        600,
    )
    .await
    .unwrap();
    wait_for("queued request delivery", || {
        requests::inbox(&a)
            .iter()
            .any(|i| i.request == request && i.state == InboxState::Pending)
    })
    .await;
    let (status, inbox) = a.desk.ui_query("/ui/v1/inbox").await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(inbox[0]["id"], request.id.as_str());
    let (status, summary) = a.desk.ui_query("/ui/v1/summary").await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(summary["pending_inbox"], 1);
    requests::decide_local(
        &a,
        &request.id,
        ApprovalDecision::Approve {
            scopes: vec![Capability::Exec],
            ttl_secs: 300,
        },
    )
    .await
    .unwrap();
    wait_for("signed grant", || {
        b.grants
            .held_for(&b_id, &a_id, Capability::Exec, now())
            .is_some()
    })
    .await;
    let (status, summary) = a.desk.ui_query("/ui/v1/summary").await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(summary["pending_inbox"], 0);
    let result = ops::exec(&b, &a_id, echo(), |_| {}).await.unwrap();
    assert_eq!(result.exit_code, Some(0));
    assert_eq!(result.stdout.trim(), "hi");

    // Local denial on target notifies the desk (inbox becomes Denied, pending_inbox == 0).
    let req_deny = requests::submit_request(
        &b,
        &a_id,
        RequestKind::Access {
            scopes: vec![Capability::Exec],
            ttl_secs: 300,
        },
        "deny online test".into(),
        600,
    )
    .await
    .unwrap();
    wait_for("queued deny request delivery", || {
        requests::inbox(&a)
            .iter()
            .any(|i| i.request == req_deny && i.state == InboxState::Pending)
    })
    .await;
    let (status, summary) = a.desk.ui_query("/ui/v1/summary").await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(summary["pending_inbox"], 1);
    requests::decide_local(
        &a,
        &req_deny.id,
        ApprovalDecision::Deny { note: "no".into() },
    )
    .await
    .unwrap();
    let (status, inbox) = a.desk.ui_query("/ui/v1/inbox").await.unwrap();
    assert_eq!(status, 200);
    let denied_item = inbox
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == req_deny.id.as_str())
        .unwrap();
    assert_eq!(denied_item["state"], "denied");
    let (status, summary) = a.desk.ui_query("/ui/v1/summary").await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(summary["pending_inbox"], 0);

    // Queue another request, shut the desk down, and confirm local denial still succeeds offline.
    let req_offline = requests::submit_request(
        &b,
        &a_id,
        RequestKind::Access {
            scopes: vec![Capability::Exec],
            ttl_secs: 300,
        },
        "deny offline test".into(),
        600,
    )
    .await
    .unwrap();
    wait_for("queued offline deny request delivery", || {
        requests::inbox(&a)
            .iter()
            .any(|i| i.request == req_offline && i.state == InboxState::Pending)
    })
    .await;

    issuer::revoke(&a, &b_id, "test").await.unwrap();
    wait_for("desk revocation", || {
        !b.desk.is_connected()
            && a.directory.get(&b_id).is_some_and(|p| p.revoked)
            && road.0.lock().unwrap().is_empty()
    })
    .await;
    assert!(ops::status(&b, &a_id).await.is_err());
    assert!(a.desk.is_connected() && !desk.is_finished());
    worker.abort();
    admin.abort();
    desk.abort();
    let _ = worker.await;
    let _ = admin.await;
    let _ = desk.await;
    // Local denial still succeeds even after the desk is gone.
    requests::decide_local(
        &a,
        &req_offline.id,
        ApprovalDecision::Deny {
            note: String::new(),
        },
    )
    .await
    .unwrap();
    assert!(
        requests::inbox(&a)
            .iter()
            .any(|i| i.request == req_offline && i.state == InboxState::Denied)
    );
}

#[test]
fn real_agents_enroll_relay_approve_and_revoke_without_easytier() {
    // Drop all background tasks and SQLite handles before TempDir cleanup on Windows.
    let dir = tempfile::tempdir().unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        timeout(Duration::from_secs(75), exercise(dir.path()))
            .await
            .expect("agent flow stalled");
    });
}
