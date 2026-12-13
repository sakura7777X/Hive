use super::*;
use crate::{db, inbox, lights, rollout};
use hive_proto::{
    grant::{AccessRequest, Grant, GrantOrigin, RequestKind},
    heartbeat::{Heartbeat, RoadMode, RoadStatus},
    policy::Capability,
    release::{ReleaseManifest, RolloutOrder, RolloutStage},
};

fn hb(agent: &Agent) -> Heartbeat {
    Heartbeat {
        v: 1,
        device_id: agent.id().clone(),
        seq: 1,
        at: now(),
        agent_version: "2".into(),
        platform: Platform::Linux,
        hostname: "host".into(),
        metrics: Default::default(),
        road: RoadStatus {
            mode: RoadMode::Tun,
            et_version: None,
            networks: vec![],
        },
        busy: Default::default(),
        clock_skew_secs: None,
    }
}
#[tokio::test]
async fn c_heartbeat_needs_both_manager_and_signature() {
    let l = Lab::new().await;
    let b = l.a.child("manager", Role::B);
    let other = l.a.child("other", Role::B);
    let c = b.child("child", Role::C);
    let mut ws = l.connect(&b).await;
    let mut wrong = l.connect(&other).await;
    let frame = |key: &DeviceKey| D::RelayHeartbeat {
        hb: key.sign(&hb(&c)),
        chain: c.chain.clone(),
    };
    send(&mut wrong, frame(&c.key)).await;
    until(&mut wrong, |f| matches!(f, S::Error { .. })).await;
    send(&mut ws, frame(&b.key)).await;
    until(&mut ws, |f| matches!(f, S::Error { .. })).await;
    let mut events = l.app.events.subscribe();
    send(&mut ws, frame(&c.key)).await;
    let e = timeout(Duration::from_secs(3), events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(e,hive_proto::ui::UiEvent::Device{device} if device.device_id==*c.id() && device.manager.as_ref()==Some(b.id()))
    );
    assert!(l.device(c.id()).await.hb.is_some());
}
#[tokio::test]
async fn signed_request_cc_and_live_grant() {
    let l = Lab::new().await;
    let b = l.a.child("worker", Role::B);
    let x = l.a.child("owner", Role::X);
    let mut ws = l.connect(&b).await;
    let mut admin = l.connect(&l.a).await;
    let request = AccessRequest {
        v: 1,
        id: new_nonce(),
        from: b.id().clone(),
        to: l.a.id().clone(),
        kind: RequestKind::Access {
            scopes: vec![Capability::Exec],
            ttl_secs: 60,
        },
        reason: "test".into(),
        issued_at: now(),
        expires_at: now() + 3600,
    };
    let letter = b.letter(
        Recipient::Device(l.a.id().clone()),
        Action::RequestSubmit,
        &b.key.sign(&request),
    );
    send(
        &mut ws,
        D::Send {
            client_ref: 1,
            letter,
            body_b64: None,
        },
    )
    .await;
    until(&mut ws, |f| matches!(f, S::SendAck { .. })).await;
    let g = Grant {
        v: 1,
        id: new_nonce(),
        grantor: l.a.id().clone(),
        grantee: b.id().clone(),
        scopes: vec![Capability::Exec],
        issued_at: now(),
        expires_at: Some(now() + 60),
        origin: GrantOrigin::Toggle,
        reason: None,
    };
    let letter = l.a.letter(
        Recipient::Device(b.id().clone()),
        Action::GrantDeliver,
        &l.a.key.sign(&g),
    );
    send(
        &mut admin,
        D::Send {
            client_ref: 2,
            letter,
            body_b64: None,
        },
    )
    .await;
    until(&mut admin, |f| matches!(f, S::SendAck { .. })).await;
    l.app
        .tx(move |ctx| {
            let cc = inbox::items(ctx.db, x.id(), Role::X)?;
            assert_eq!(cc.len(), 1);
            assert!(cc[0].cc_owner);
            assert!(inbox::items(ctx.db, b.id(), Role::B)?.is_empty());
            let d = Device::load(ctx.db, &request.to)?;
            let grants = db::all(ctx.db, "grant")?;
            assert!(lights::capabilities(b.id(), Role::B, &d, &grants).contains(&Capability::Exec));
            assert!(
                !lights::capabilities(b.id(), Role::B, &d, &grants).contains(&Capability::Shell)
            );
            Ok(())
        })
        .await
        .unwrap();
}
#[tokio::test]
async fn rollout_requires_release_key_and_canary_heartbeat() {
    let l = Lab::new().await;
    let b = l.a.child("manager", Role::B);
    let c = b.child("canary", Role::C);
    let mut ws = l.connect(&b).await;
    let mut admin = l.connect(&l.a).await;
    let line = hive_proto::ws::CLineReport {
        c: c.id().clone(),
        network_name: "hv-canary".into(),
        c_chain: c.chain.clone(),
        c_line_ip: "10.89.1.2".into(),
        b_line_ip: "10.89.1.1".into(),
    };
    let mut changes = l.app.events.subscribe();
    send(&mut ws, D::ReportCLines { lines: vec![line] }).await;
    timeout(Duration::from_secs(3), changes.recv())
        .await
        .unwrap()
        .unwrap();
    let m = ReleaseManifest {
        v: 1,
        version: "2".into(),
        published_at: now(),
        easytier_version: "2.6.4".into(),
        notes: String::new(),
        artifacts: vec![],
    };
    let manifest = l.update.sign(&m);
    let order = l.a.key.sign(&RolloutOrder {
        v: 1,
        id: new_nonce(),
        version: m.version.clone(),
        issuer: l.a.id().clone(),
        issued_at: now(),
        manifest_sha256: hive_crypto::sha256_hex(&manifest.payload_bytes().unwrap()),
        stages: vec![
            RolloutStage {
                devices: vec![c.id().clone()],
                percent: 0,
                wait_secs: 0,
            },
            RolloutStage {
                devices: vec![],
                percent: 100,
                wait_secs: 0,
            },
        ],
    });
    assert!(
        !desk(
            &mut admin,
            &l.a,
            Action::RolloutStart,
            json!({"manifest":l.a.key.sign(&m),"order":order})
        )
        .await
    );
    assert!(
        desk(
            &mut admin,
            &l.a,
            Action::RolloutStart,
            json!({"manifest":manifest,"order":order})
        )
        .await
    );
    until(&mut ws, |f| matches!(f, S::Rollout { .. })).await;
    l.app.tx(|ctx| rollout::tick(ctx, None)).await.unwrap();
    assert!(l.device(l.a.id()).await.update.is_none());
    let mut events = l.app.events.subscribe();
    send(
        &mut ws,
        D::RelayHeartbeat {
            hb: c.key.sign(&hb(&c)),
            chain: c.chain.clone(),
        },
    )
    .await;
    timeout(Duration::from_secs(3), events.recv())
        .await
        .unwrap()
        .unwrap();
    l.app.tx(|ctx| rollout::tick(ctx, None)).await.unwrap();
    until(&mut admin, |f| matches!(f, S::Rollout { .. })).await;
}
