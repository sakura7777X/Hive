use super::*;
use crate::lights::capabilities;
use hive_crypto::{proofs::enroll_proof, rand::random_secret_b64};
use hive_proto::{
    invite::{EnrollRequest, EnrollState, Invite},
    net::{RelayData, RoadAuth},
    policy::Capability,
    revocation::Restore,
    ws::CLineReport,
};

#[tokio::test]
async fn enrollment_reconnect_and_proof() {
    let l = Lab::new().await;
    let a = &l.a;
    let b = a.child("member", Role::B);
    let mut ws = l.connect(a).await;
    let id = new_nonce();
    let inv = Invite {
        v: 1,
        id: id.clone(),
        device_id: b.id().clone(),
        name: "worker".into(),
        role: Role::B,
        issuer: a.id().clone(),
        issued_at: now(),
        expires_at: now() + 3600,
    };
    assert!(
        desk(
            &mut ws,
            a,
            Action::InviteRegister,
            json!({"invite":a.key.sign(&inv)})
        )
        .await
    );
    let enc = b.b.enc_pubkey.unwrap();
    let proof = enroll_proof(&random_secret_b64(), &id, &b.key.public(), &enc).unwrap();
    let req = EnrollRequest {
        v: 1,
        invite_id: id.clone(),
        device_id: b.id().clone(),
        pubkey: b.key.public(),
        enc_pubkey: enc,
        proof: proof.clone(),
        hostname: "worker".into(),
        platform: Platform::Linux,
        agent_version: "1".into(),
    };
    let state: EnrollState = body(l.request("/api/v1/enroll", Some(json!(req)), "").await).await;
    assert!(matches!(state, EnrollState::Pending));
    until(
        &mut ws,
        |f| matches!(f,S::EnrollPending{devices,..} if devices.len()==1),
    )
    .await;
    let previous = ws;
    let mut ws = l.connect(a).await;
    // The replaced connection may have received a directory update before closure.
    timeout(Duration::from_secs(2), async move {
        let mut old = previous;
        while let Some(Ok(_)) = old.next().await {}
    })
    .await
    .unwrap();
    until(
        &mut ws,
        |f| matches!(f,S::EnrollPending{devices,..} if devices[0].request.device_id==*b.id()),
    )
    .await;
    let mut forged = b.chain.clone();
    forged.0[0] = b.key.sign(&b.b);
    send(
        &mut ws,
        D::IssueBadge {
            invite_id: id.clone(),
            chain: forged,
        },
    )
    .await;
    until(&mut ws, |f| matches!(f, S::Error { .. })).await;
    assert!(l.road.0.lock().unwrap().is_empty());
    send(
        &mut ws,
        D::IssueBadge {
            invite_id: id.clone(),
            chain: b.chain.clone(),
        },
    )
    .await;
    until(
        &mut ws,
        |f| matches!(f,S::Directory{peers} if peers.len()==2),
    )
    .await;
    let path = format!("/api/v1/enroll/{id}?proof=");
    assert_eq!(
        l.request(&(path.clone() + "bad"), None, "").await.status(),
        403
    );
    let state: EnrollState = body(l.request(&(path + &proof), None, "").await).await;
    let EnrollState::Issued { chain, assignments } = state else {
        panic!()
    };
    assert_eq!(chain, b.chain);
    assert_eq!(assignments[0].ipv4, "10.88.0.3/24");
    assert!(matches!(assignments[0].auth, RoadAuth::Credential { .. }));
    assert!(
        l.road
            .0
            .lock()
            .unwrap()
            .values()
            .any(|c| *c == (30 * 86400, true))
    );
    assert_eq!(
        l.request("/api/v1/enroll", Some(json!(req)), "")
            .await
            .status(),
        409
    );
}
#[tokio::test]
async fn handshake_and_cline_isolation() {
    let l = Lab::new().await;
    let b = l.a.child("manager", Role::B);
    refused(l.hello(&b, false).await).await;
    let mut browser = l.a.child("browser", Role::X);
    browser.b.holder = HolderKind::Browser;
    browser.chain = l.a.issue(browser.b.clone());
    refused(l.hello(&browser, true).await).await;
    let c = b.child("child", Role::C);
    refused(l.hello(&c, true).await).await;
    let s = l.a.child("vps", Role::S);
    let mut vps = l.connect(&s).await;
    let mut ws = l.connect(&b).await;
    let line = CLineReport {
        c: c.id().clone(),
        network_name: "hv-123".into(),
        c_chain: c.chain.clone(),
        b_line_ip: "10.89.1.1".into(),
        c_line_ip: "10.89.1.2".into(),
    };
    send(&mut ws, D::ReportCLines { lines: vec![line] }).await;
    let S::Assignments { assignments } =
        until(&mut vps, |f| matches!(f, S::Assignments { .. })).await
    else {
        panic!()
    };
    let a = &assignments[0];
    assert_eq!(a.ipv4, "10.88.0.1/24");
    assert_eq!(a.relay_data, RelayData::ControlOnly);
    assert_eq!(a.relay_network_whitelist.as_ref().unwrap(), &["hv-123"]);
    assert!(!a.private_mode && a.secure_mode && a.revision == 2);
    assert!(l.device(c.id()).await.assignment.is_none());
}
#[tokio::test]
async fn offline_mail_and_signed_reply() {
    let l = Lab::new().await;
    let b = l.a.child("worker", Role::B);
    let x = l.a.child("owner", Role::X);
    let mut first = l.connect(&b).await;
    first.close(None).await.unwrap();
    let mut ws = l.connect(&x).await;
    let to = Recipient::Device(b.id().clone());
    let expired = x.writer().letter(
        to.clone(),
        Action::StatusGet,
        &(),
        now() - 100,
        1,
        None,
        None,
    );
    for letter in [expired, l.a.letter(to.clone(), Action::StatusGet, &())] {
        send(
            &mut ws,
            D::Send {
                client_ref: 2,
                letter,
            },
        )
        .await;
        until(&mut ws, |f| matches!(f, S::Error { .. })).await;
    }
    let letter = x.letter(to, Action::StatusGet, &());
    send(
        &mut ws,
        D::Send {
            client_ref: u64::MAX,
            letter: letter.clone(),
        },
    )
    .await;
    let S::SendAck { relay_id, .. } = until(&mut ws, |f| matches!(f, S::SendAck { .. })).await
    else {
        panic!()
    };
    let mut target = l.connect(&b).await;
    let S::Deliver {
        relay_id: received,
        letter: actual,
    } = recv(&mut target).await
    else {
        panic!()
    };
    assert_eq!(actual, letter);
    assert_eq!(received, relay_id);
    let reply = b.writer().reply(
        x.id(),
        &letter.envelope.decode_unverified().unwrap().id,
        Ok(json!("ok")),
        now(),
    );
    send(
        &mut target,
        D::Reply {
            relay_id,
            reply: reply.clone(),
        },
    )
    .await;
    until(
        &mut ws,
        |f| matches!(f,S::DeliverReply{client_ref:u64::MAX,reply:r} if r==&reply),
    )
    .await;
}
#[tokio::test]
async fn revoke_hold_release_restore() {
    let l = Lab::new().await;
    let a = &l.a;
    let mut admin = l.connect(a).await;
    let x = a.child("owner", Role::X);
    let mut owner = l.connect(&x).await;
    let mut targets = vec![];
    for i in 0..4 {
        let b = a.child(&format!("worker-{i}"), Role::B);
        let _ws = l.connect(&b).await;
        let key = l.device(b.id()).await.credential.unwrap();
        send(&mut admin, a.notice(&b)).await;
        if i < 3 {
            until(
                &mut owner,
                |f| matches!(f,S::Revocations{revocations,..} if revocations.len()==i+1),
            )
            .await;
            l.app.retire().await.unwrap();
            assert!(!l.road.0.lock().unwrap().contains_key(&key));
            assert!(l.device(b.id()).await.revoked);
            refused(l.hello(&b, true).await).await;
        } else {
            until(
                &mut owner,
                |f| matches!(f,S::Notify{notification} if notification.kind=="held"),
            )
            .await;
            assert!(!l.device(b.id()).await.revoked);
            assert!(
                desk(
                    &mut owner,
                    &x,
                    Action::HeldRelease,
                    json!({"held_id":1,"release":true})
                )
                .await
            );
            assert!(l.device(b.id()).await.revoked);
        }
        targets.push(b);
    }
    let restore = l.root.sign(&Restore {
        v: 1,
        id: new_nonce(),
        target_pubkey: targets[0].key.public(),
        reason: String::new(),
        issued_at: now(),
    });
    send(&mut admin, D::PublishRestore { restore }).await;
    until(
        &mut owner,
        |f| matches!(f,S::Revocations{restores,..} if !restores.is_empty()),
    )
    .await;
    let _socket = l.connect(&targets[0]).await;
}
#[tokio::test]
async fn metadata_and_policy() {
    let l = Lab::new().await;
    let x = l.a.child("owner", Role::X);
    let b = l.a.child("worker", Role::B);
    let mut owner = l.connect(&x).await;
    let mut admin = l.connect(&l.a).await;
    let mut worker = l.connect(&b).await;
    for (agent, socket, allowed) in [
        (&x, &mut owner, true),
        (&l.a, &mut admin, true),
        (&b, &mut worker, false),
    ] {
        assert_eq!(
            desk(
                socket,
                agent,
                Action::MetaSet,
                json!({"device":x.id(),"name":agent.id()})
            )
            .await,
            allowed
        );
    }
    let target = l.device(x.id()).await;
    assert_eq!(target.meta.name, "admin");
    assert!(capabilities(l.a.id(), Role::A, &target, &[]).contains(&Capability::Network));
    assert!(!capabilities(b.id(), Role::B, &target, &[]).contains(&Capability::Exec));
    let target = l.device(b.id()).await;
    assert!(capabilities(x.id(), Role::X, &target, &[]).contains(&Capability::FilesPublic));
    assert!(!capabilities(x.id(), Role::X, &target, &[]).contains(&Capability::Exec));
}
