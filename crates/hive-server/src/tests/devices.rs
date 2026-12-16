use super::*;
use crate::lights::capabilities;
use base64::{Engine, engine::general_purpose::STANDARD};
use hive_crypto::{proofs::enroll_proof, rand::random_secret_b64};
use hive_proto::{
    envelope::FallbackMode,
    files::{Folder, PutParams},
    invite::{EnrollRequest, EnrollState, Invite},
    limits::{DESK_FRAME_MAX, RELAY_BODY_MAX, RELAY_FILE_MAX, RELAY_SEALED_MAX},
    net::{NetKind, RelayData, RoadAuth},
    policy::Capability,
    revocation::Restore,
    ws::CLineReport,
};

#[test]
fn sealed_file_at_plaintext_limit_fits_both_directions() {
    let root = RootKey::from_seed_for_tests(hive_crypto::random_bytes());
    let a = Agent::admin(&root);
    let b = a.child("worker", Role::B);
    let data = vec![0; RELAY_FILE_MAX as usize];
    let p = PutParams {
        folder: Folder::Public,
        path: "daily".into(),
        size: RELAY_FILE_MAX,
        sha256: hive_crypto::sha256_hex(&data),
        upload_id: None,
        offset: 0,
    };
    let letter = a.writer().letter(
        Recipient::Device(b.id().clone()),
        Action::FilesPut,
        &p,
        now(),
        600,
        None,
        Some(p.sha256.clone()),
    );
    let nonce = letter.envelope.decode_unverified().unwrap().id;
    let sealed =
        hive_crypto::seal::seal(&b.b.enc_pubkey.unwrap(), &data, nonce.as_str().as_bytes());
    drop(data);
    let raw = serde_json::to_vec(&sealed).unwrap();
    assert_eq!(raw.len(), RELAY_SEALED_MAX);
    drop(sealed);
    let body = STANDARD.encode(&raw);
    drop(raw);
    assert_eq!(body.len(), RELAY_BODY_MAX);
    let limit = DESK_FRAME_MAX;
    let send = D::Send {
        client_ref: u64::MAX,
        letter,
        body_b64: Some(body),
    };
    assert!(serde_json::to_vec(&send).unwrap().len() <= limit);
    let D::Send { body_b64, .. } = send else {
        unreachable!()
    };
    let reply = a
        .writer()
        .reply(b.id(), &nonce, Ok(json!({"size":p.size})), now());
    let reply = D::Reply {
        relay_id: u64::MAX,
        reply,
        body_b64,
    };
    assert!(serde_json::to_vec(&reply).unwrap().len() <= limit);
}

#[tokio::test]
async fn exec_reply_survives_expired_delivery_without_reviving_it() {
    let (app, a, b) = Lab::offline().await;
    let (a, b, nonce, signed) = app
        .tx(move |ctx| {
            let t = now();
            let letter = a.writer().letter(
                Recipient::Device(b.id().clone()),
                Action::ExecRun,
                &json!({"argv":["test"]}),
                t,
                120,
                None,
                None,
            );
            let nonce = letter.envelope.decode_unverified()?.id;
            crate::mailbox::send(ctx, &a.b, 7, letter, None)?;
            let relay_id = ctx.db.query_row("SELECT id FROM mail", [], |r| r.get(0))?;
            assert_eq!(
                ctx.db
                    .execute("DELETE FROM mail WHERE expires<?", [t + 180])?,
                1
            );
            let signed = b
                .writer()
                .reply(a.id(), &nonce, Ok(json!({"exit_code":0})), t + 180);
            crate::mailbox::answer(ctx, &b.b, relay_id, Some(signed.clone()), None)?;
            Ok((a, b, nonce, signed))
        })
        .await
        .unwrap();
    app.tx(move |ctx| {
        let p = json!({"exec_id":nonce});
        let fetch = |ctx: &mut crate::state::Ctx, sender: &Agent| -> anyhow::Result<Value> {
            let letter = sender.letter(Recipient::Server, Action::ExecResult, &p);
            let opened = crate::mailbox::open(ctx, &sender.b, &letter)?;
            Ok(crate::server_letters::execute(ctx, opened)?.result)
        };
        assert!(fetch(ctx, &b).is_err());
        assert!(fetch(ctx, &a)? == serde_json::to_value(signed)?);
        ctx.app.completions.lock().unwrap().expire(now() + 301);
        assert!(fetch(ctx, &a).is_err());
        Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn first_hello_registers_root_appointed_admin() {
    let l = Lab::new().await;
    let a = &l.a;
    assert_eq!(a.chain.0.len(), 1);
    let mut ws = l.hello(a, true).await;
    let S::Welcome {
        assignments,
        directory,
        ..
    } = recv(&mut ws).await
    else {
        panic!()
    };
    let stored = l.device(a.id()).await;
    assert!(!stored.revoked && stored.assignments() == assignments);
    assert_eq!(assignments[0].ipv4, "10.88.0.2/24");
    assert!(matches!(assignments[0].auth, RoadAuth::Secret { .. }));
    assert_eq!(directory.len(), 1);
    assert_eq!(directory[0].device_id, *a.id());
    assert_eq!(directory[0].ipv4, stored.ip());
    assert_eq!(directory[0].enc_pubkey, a.b.enc_pubkey);
}

async fn set_invite_expiry(app: &App, id: &hive_proto::ids::Nonce, at: i64) {
    let id = id.as_str().to_owned();
    app.tx(move |ctx| {
        ctx.db.execute(
            "UPDATE records SET doc=json_set(doc,'$.expires',?1) WHERE bucket='invite' AND id=?2",
            rusqlite::params![at, id],
        )?;
        Ok(())
    })
    .await
    .unwrap();
}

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
    // Nobody approved it before the invite ran out: the device is told, and stops waiting.
    let poll = format!("/api/v1/enroll/{id}?proof={proof}");
    set_invite_expiry(&l.app, &id, now() - 60).await;
    let state: EnrollState = body(l.request(&poll, None, "").await).await;
    assert!(matches!(state, EnrollState::Expired));
    set_invite_expiry(&l.app, &id, now() + 3600).await;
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
    assert_eq!(l.request(&(path + "bad"), None, "").await.status(), 403);
    // Approved in time, but the device (switched off right after enrolling) comes to collect
    // only after the invite ran out: its first pickup still gets the badge and the road.
    set_invite_expiry(&l.app, &id, now() - 60).await;
    let state: EnrollState = body(l.request(&poll, None, "").await).await;
    let EnrollState::Issued { chain, assignments } = state else {
        panic!("{state:?}")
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
            .any(|c| c.ttl_secs == 30 * 86400 && c.allow_relay)
    );
    assert_eq!(
        l.request("/api/v1/enroll", Some(json!(req)), "")
            .await
            .status(),
        409
    );
    // Revoked before it came back: a final "rejected", not a 403 it would retry forever.
    let device = b.id().clone();
    l.app
        .tx(move |ctx| {
            let mut d = Device::load(ctx.db, &device)?;
            d.revoked = true;
            d.save(ctx)
        })
        .await
        .unwrap();
    let state: EnrollState = body(l.request(&poll, None, "").await).await;
    assert!(matches!(state, EnrollState::Rejected { .. }), "{state:?}");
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
    for _ in 0..50 {
        if l.app
            .tx({
                let c = c.id().clone();
                move |ctx| Ok(Device::find(ctx.db, &c)?.is_some_and(|d| d.line.is_some()))
            })
            .await
            .unwrap()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The VPS's main node never carries data, so a new private line changes nothing there.
    let stored = l.device(s.id()).await;
    let main = stored.assignment.as_ref().unwrap();
    assert_eq!(main.ipv4, "10.88.0.1/24");
    assert_eq!(main.relay_data, RelayData::ControlOnly);
    assert_eq!(main.relay_network_whitelist.as_deref(), Some(&[][..]));
    assert!(!main.private_mode && main.secure_mode && main.revision == 1);
    assert!(stored.relay.is_none());
    assert!(l.device(c.id()).await.assignment.is_none());

    // Switching the standby relay on gives the VPS a second, address-less node that may
    // carry the main network and the private line.
    let admin = l.a.id().clone();
    l.app
        .tx(move |ctx| crate::fallback::tick(ctx, Some((&admin, FallbackMode::ForceOn))))
        .await
        .unwrap();
    let S::Assignments { assignments } =
        until(&mut vps, |f| matches!(f, S::Assignments { .. })).await
    else {
        panic!()
    };
    assert_eq!(assignments.len(), 2);
    let relay = &assignments[1];
    assert_eq!(relay.kind, NetKind::Relay);
    assert_eq!(relay.ipv4, "");
    assert_eq!(relay.relay_data, RelayData::Normal);
    // The private line and the main network itself (else the relay says "avoid me").
    let list = relay.relay_network_whitelist.as_ref().unwrap();
    assert!(list.contains(&"hv-123".to_string()) && list.contains(&relay.network_name));
    assert_eq!(list.len(), 2);
    assert_eq!(relay.listeners, ["tcp://0.0.0.0:11020"]);
    assert_eq!(relay.peers[0].uri, "tcp://127.0.0.1:11010");
    assert!(matches!(relay.auth, RoadAuth::Secret { .. }));
    assert_eq!(assignments[0].relay_data, RelayData::ControlOnly);
    // ... and off again removes it.
    let admin = l.a.id().clone();
    l.app
        .tx(move |ctx| crate::fallback::tick(ctx, Some((&admin, FallbackMode::ForceOff))))
        .await
        .unwrap();
    let S::Assignments { assignments } =
        until(&mut vps, |f| matches!(f, S::Assignments { .. })).await
    else {
        panic!()
    };
    assert_eq!(assignments.len(), 1);
    // Members always list the standby relay, the VPS itself does not.
    let _admin_ws = l.connect(&l.a).await;
    let admin = l.device(l.a.id()).await;
    let uris: Vec<_> = admin
        .assignment
        .as_ref()
        .unwrap()
        .peers
        .iter()
        .map(|p| p.uri.as_str())
        .collect();
    assert_eq!(
        uris,
        [
            "tcp://hive.example.com:11010",
            "tcp://hive.example.com:11020"
        ]
    );
    assert!(!main.peers.iter().any(|p| p.uri.ends_with(":11020")));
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
                body_b64: None,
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
            body_b64: None,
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
        body_b64: None,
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
            body_b64: None,
        },
    )
    .await;
    until(
        &mut ws,
        |f| matches!(f,S::DeliverReply{client_ref:u64::MAX,reply:r,body_b64:None} if r==&reply),
    )
    .await;
}
#[tokio::test]
async fn relayed_files_survive_reconnect_and_only_live_until_ack_or_expiry() {
    let l = Lab::new().await;
    let a = &l.a;
    let b = a.child("worker", Role::B);
    let mut admin = l.connect(a).await;
    let mut worker = l.connect(&b).await;
    let upload = |body: &str, ttl| D::Send {
        client_ref: 3,
        letter: a.writer().letter(
            Recipient::Device(b.id().clone()),
            Action::FilesPut,
            &(),
            now(),
            ttl,
            None,
            None,
        ),
        body_b64: Some(body.into()),
    };
    send(&mut admin, upload("not+padded", 60)).await;
    until(&mut admin, |f| matches!(f, S::Error { .. })).await;
    let opaque = "+/8=";
    send(&mut admin, upload(opaque, 60)).await;
    let S::SendAck { relay_id, .. } = until(&mut admin, |f| matches!(f, S::SendAck { .. })).await
    else {
        panic!()
    };
    let delivered = |f: &S| matches!(f,S::Deliver{relay_id:id,body_b64:Some(data),..} if *id == relay_id && data == opaque);
    until(&mut worker, delivered).await;
    let mut worker = l.connect(&b).await;
    until(&mut worker, delivered).await;
    send(&mut worker, D::Ack { relay_id }).await;
    let letter = b.letter(Recipient::Device(a.id().clone()), Action::FilesGet, &());
    let nonce = letter.envelope.decode_unverified().unwrap().id;
    send(
        &mut worker,
        D::Send {
            client_ref: 4,
            letter,
            body_b64: None,
        },
    )
    .await;
    let S::Deliver { relay_id, .. } = until(&mut admin, |f| matches!(f, S::Deliver { .. })).await
    else {
        panic!()
    };
    assert!(l.app.uploads.lock().unwrap().is_empty());
    let reply = a
        .writer()
        .reply(b.id(), &nonce, Ok(json!({"size":1})), now());
    send(
        &mut admin,
        D::Reply {
            relay_id,
            reply,
            body_b64: Some(opaque.into()),
        },
    )
    .await;
    until(
        &mut worker,
        |f| matches!(f, S::DeliverReply { client_ref:4,body_b64:Some(data),.. } if data == opaque),
    )
    .await;
    worker.close(None).await.unwrap();
    send(&mut admin, upload(opaque, 1)).await;
    until(&mut admin, |f| matches!(f, S::SendAck { .. })).await;
    assert_eq!(l.app.uploads.lock().unwrap().len(), 1);
    timeout(Duration::from_secs(4), async {
        while !l.app.uploads.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn broadcasts_have_one_receipt_and_reach_only_active_main_members() {
    let l = Lab::new().await;
    let a = &l.a;
    let b = a.child("worker", Role::B);
    let x = a.child("owner", Role::X);
    let revoked = a.child("revoked", Role::D);
    let mut admin = l.connect(a).await;
    let mut owner = l.connect(&x).await;
    let mut worker = l.connect(&b).await;
    let _revoked = l.connect(&revoked).await;
    send(&mut admin, a.notice(&revoked)).await;
    until(&mut owner, |f| matches!(f, S::Revocations { .. })).await;

    for (ws, agent, action) in [
        (&mut worker, &b, Action::NetDisconnect),
        (&mut admin, a, Action::StatusGet),
    ] {
        send(
            ws,
            D::Send {
                client_ref: 7,
                letter: agent.letter(Recipient::Broadcast, action, &()),
                body_b64: None,
            },
        )
        .await;
        until(ws, |f| matches!(f, S::DeskReply { reply, .. } if !reply.ok)).await;
    }
    worker.close(None).await.unwrap();
    timeout(Duration::from_secs(3), async {
        while l.app.live.lock().unwrap().contains_key(b.id()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    for action in [Action::NetDisconnect, Action::NetReconnect] {
        let letter = a.letter(Recipient::Broadcast, action, &());
        let nonce = letter.envelope.decode_unverified().unwrap().id;
        send(
            &mut admin,
            D::Send {
                client_ref: 8,
                letter: letter.clone(),
                body_b64: None,
            },
        )
        .await;
        let S::DeskReply {
            client_ref: 8,
            reply,
        } = until(&mut admin, |f| {
            assert!(!matches!(
                f,
                S::SendAck { .. } | S::DeliverReply { .. } | S::Deliver { .. }
            ));
            matches!(f, S::DeskReply { .. })
        })
        .await
        else {
            panic!()
        };
        assert!(reply.ok && reply.in_reply_to == nonce);
        let expected = if action == Action::NetDisconnect {
            until(
                &mut owner,
                |f| matches!(f, S::Notify { notification } if notification.title == "一键断开"),
            )
            .await;
            worker = l.connect(&b).await;
            json!({"delivered":1, "queued":1})
        } else {
            json!({"delivered":2, "queued":0})
        };
        assert_eq!(reply.result, expected);
        for (agent, ws) in [(&x, &mut owner), (&b, &mut worker)] {
            let S::Deliver {
                relay_id,
                letter: received,
                ..
            } = until(ws, |f| matches!(f, S::Deliver { .. })).await
            else {
                panic!()
            };
            assert_eq!(received, letter);
            let reply = agent.writer().reply(a.id(), &nonce, Ok(Value::Null), now());
            send(
                ws,
                D::Reply {
                    relay_id,
                    reply,
                    body_b64: None,
                },
            )
            .await;
            send(
                ws,
                D::UiQuery {
                    query_ref: 1,
                    path: "/ui/v1/summary".into(),
                },
            )
            .await;
            until(ws, |f| matches!(f, S::UiAnswer { status: 200, .. })).await;
        }
    }
    l.app
        .tx(|ctx| {
            let remaining: i64 = ctx
                .db
                .query_row("SELECT count(*) FROM mail", [], |r| r.get(0))?;
            assert_eq!(remaining, 0);
            let page = crate::audit::page(ctx.db, Default::default())?;
            assert!(page.events.iter().any(|e| e.summary == "一键断开"));
            Ok(())
        })
        .await
        .unwrap();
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
#[tokio::test]
async fn no_switching_off_right_after_a_desk_restart() {
    use hive_proto::limits::FALLBACK_RESTART_GRACE_SECS;
    let l = Lab::new().await;
    let t = now();
    let fresh = l
        .app
        .tx(move |ctx| crate::fallback::observe(ctx, t))
        .await
        .unwrap();
    assert!(!fresh.holds_without_relay, "no reports yet is no evidence");
    let settled = l
        .app
        .tx(move |ctx| crate::fallback::observe(ctx, t + FALLBACK_RESTART_GRACE_SECS))
        .await
        .unwrap();
    assert!(settled.holds_without_relay);
}
#[tokio::test]
async fn devices_seeing_each_other_only_through_the_vps_main_node_are_cut_off() {
    use hive_proto::{
        heartbeat::{Heartbeat, NetStatus, PeerLink, RoadMode, RoadStatus},
        net::PathKind,
    };
    let l = Lab::new().await;
    let (b1, b2) = (l.a.child("b-one", Role::B), l.a.child("b-two", Role::B));
    let beat = |me: &Agent, peer: &Agent, path: PathKind| Heartbeat {
        v: 1,
        device_id: me.id().clone(),
        seq: 1,
        at: now(),
        agent_version: "1".into(),
        platform: Platform::Linux,
        hostname: "host".into(),
        metrics: Default::default(),
        road: RoadStatus {
            mode: RoadMode::Tun,
            et_version: None,
            networks: vec![NetStatus {
                id: "main".into(),
                running: true,
                ipv4: None,
                // hive-et classifies a route whose next hop is the VPS main node as
                // unreachable: that node drops data.
                peers: vec![PeerLink {
                    device: Some(peer.id().clone()),
                    ipv4: None,
                    path,
                    latency_ms: None,
                    loss_pct: None,
                }],
                nodes: vec![],
                relays: vec![],
                generation: None,
            }],
            open_ports: Default::default(),
            desk_only: false,
        },
        busy: Default::default(),
        clock_skew_secs: None,
        rollback_order: None,
        update_confirmed: true,
    };
    let mut w1 = l.connect(&b1).await;
    let mut w2 = l.connect(&b2).await;
    send(
        &mut w1,
        D::Heartbeat {
            hb: beat(&b1, &b2, PathKind::Unreachable),
        },
    )
    .await;
    send(
        &mut w2,
        D::Heartbeat {
            hb: beat(&b2, &b1, PathKind::Unreachable),
        },
    )
    .await;
    for _ in 0..100 {
        let (d1, d2) = (l.device(b1.id()).await, l.device(b2.id()).await);
        if d1.hb.is_some() && d2.hb.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let t = now();
    let obs = l
        .app
        .tx(move |ctx| crate::fallback::observe(ctx, t))
        .await
        .unwrap();
    assert_eq!(obs.unreachable.len(), 1, "{obs:?}");
    // One side reaching the other is not enough (lab, bug 4): b2 still cannot reach b1.
    send(
        &mut w1,
        D::Heartbeat {
            hb: beat(&b1, &b2, PathKind::Fallback),
        },
    )
    .await;
    for _ in 0..100 {
        let reached = l
            .device(b1.id())
            .await
            .hb
            .is_some_and(|h| h.road.networks[0].peers[0].path == PathKind::Fallback);
        if reached {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let obs = l
        .app
        .tx(move |ctx| crate::fallback::observe(ctx, t))
        .await
        .unwrap();
    assert_eq!(obs.unreachable.len(), 1, "one-sided: {obs:?}");
    // Both sides through the standby relay: fine.
    send(
        &mut w2,
        D::Heartbeat {
            hb: beat(&b2, &b1, PathKind::Fallback),
        },
    )
    .await;
    for _ in 0..100 {
        let reached = l
            .device(b2.id())
            .await
            .hb
            .is_some_and(|h| h.road.networks[0].peers[0].path == PathKind::Fallback);
        if reached {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let obs = l
        .app
        .tx(move |ctx| crate::fallback::observe(ctx, t))
        .await
        .unwrap();
    assert!(obs.unreachable.is_empty(), "{obs:?}");
}

#[tokio::test]
async fn cline_report_skips_revoked_c_and_registers_healthy_c() {
    let l = Lab::new().await;
    let b = l.a.child("manager", Role::B);
    let c_revoked = b.child("revoked-c", Role::C);
    let c_good = b.child("healthy-c", Role::C);
    let mut a_ws = l.connect(&l.a).await;
    let mut b_ws = l.connect(&b).await;

    let revoked_line = CLineReport {
        c: c_revoked.id().clone(),
        network_name: "hv-revoked".into(),
        c_chain: c_revoked.chain.clone(),
        b_line_ip: "10.89.1.1".into(),
        c_line_ip: "10.89.1.2".into(),
    };
    let good_line = CLineReport {
        c: c_good.id().clone(),
        network_name: "hv-good".into(),
        c_chain: c_good.chain.clone(),
        b_line_ip: "10.89.2.1".into(),
        c_line_ip: "10.89.2.2".into(),
    };

    // Register c_revoked first so A can revoke it on the desk.
    send(
        &mut b_ws,
        D::ReportCLines {
            lines: vec![revoked_line.clone()],
        },
    )
    .await;
    send(
        &mut b_ws,
        D::UiQuery {
            query_ref: 1,
            path: "/devices".into(),
        },
    )
    .await;
    until(&mut b_ws, |f| matches!(f, S::UiAnswer { query_ref: 1, .. })).await;
    assert_eq!(
        l.device(c_revoked.id()).await.line.as_deref(),
        Some("hv-revoked")
    );

    // A revokes c_revoked.
    send(&mut a_ws, l.a.notice(&c_revoked)).await;
    until(&mut b_ws, |f| matches!(f, S::Revocations { .. })).await;
    assert!(l.device(c_revoked.id()).await.revoked);

    // B still reports both c_revoked and c_good: desk skips c_revoked and registers c_good.
    send(
        &mut b_ws,
        D::ReportCLines {
            lines: vec![revoked_line.clone(), good_line.clone()],
        },
    )
    .await;
    send(
        &mut b_ws,
        D::UiQuery {
            query_ref: 2,
            path: "/devices".into(),
        },
    )
    .await;
    until(&mut b_ws, |f| matches!(f, S::UiAnswer { query_ref: 2, .. })).await;

    let good = l.device(c_good.id()).await;
    assert!(!good.revoked);
    assert_eq!(good.line.as_deref(), Some("hv-good"));
    let rev = l.device(c_revoked.id()).await;
    assert!(rev.revoked);
    assert!(rev.line.is_none());

    // Confirm roster::report returns only the registered Cs (what rollout::lines_reported gets).
    // A C whose badge ran out long ago is left out in the same way.
    let mut gone = b.child("gone-c", Role::C);
    gone.b.issued_at = now() - 1000;
    gone.b.valid_until = now() - 500;
    let expired_line = CLineReport {
        c: gone.id().clone(),
        network_name: "hv-gone".into(),
        c_chain: b.issue(gone.b.clone()),
        b_line_ip: "10.89.3.1".into(),
        c_line_ip: "10.89.3.2".into(),
    };
    let b_badge = b.b.clone();
    let lines = vec![expired_line, revoked_line, good_line];
    let reported = l
        .app
        .tx(move |ctx| crate::roster::report(ctx, &b_badge, lines))
        .await
        .unwrap();
    assert_eq!(reported, vec![c_good.id().clone()]);
}

#[tokio::test]
async fn cline_report_rejects_forged_entries_without_changing_anything() {
    let l = Lab::new().await;
    let b1 = l.a.child("manager-1", Role::B);
    let b2 = l.a.child("manager-2", Role::B);
    let c_existing = b1.child("existing-c", Role::C);
    let c_new = b1.child("new-c", Role::C);
    let c_other = b2.child("other-c", Role::C);
    let mut a_ws = l.connect(&l.a).await;
    let mut b1_ws = l.connect(&b1).await;
    let mut b2_ws = l.connect(&b2).await;

    let existing_line = CLineReport {
        c: c_existing.id().clone(),
        network_name: "hv-existing".into(),
        c_chain: c_existing.chain.clone(),
        b_line_ip: "10.89.1.1".into(),
        c_line_ip: "10.89.1.2".into(),
    };
    send(
        &mut b1_ws,
        D::ReportCLines {
            lines: vec![existing_line],
        },
    )
    .await;
    send(
        &mut b1_ws,
        D::UiQuery {
            query_ref: 1,
            path: "/devices".into(),
        },
    )
    .await;
    until(&mut b1_ws, |f| {
        matches!(f, S::UiAnswer { query_ref: 1, .. })
    })
    .await;
    assert_eq!(
        l.device(c_existing.id()).await.line.as_deref(),
        Some("hv-existing")
    );

    // Also register c_other under b2 so we can test a revoked foreign-parent entry too.
    let other_line = CLineReport {
        c: c_other.id().clone(),
        network_name: "hv-other".into(),
        c_chain: c_other.chain.clone(),
        b_line_ip: "10.89.1.1".into(),
        c_line_ip: "10.89.1.2".into(),
    };
    send(
        &mut b2_ws,
        D::ReportCLines {
            lines: vec![other_line.clone()],
        },
    )
    .await;
    send(
        &mut b2_ws,
        D::UiQuery {
            query_ref: 1,
            path: "/devices".into(),
        },
    )
    .await;
    until(&mut b2_ws, |f| {
        matches!(f, S::UiAnswer { query_ref: 1, .. })
    })
    .await;

    let new_line = CLineReport {
        c: c_new.id().clone(),
        network_name: "hv-new".into(),
        c_chain: c_new.chain.clone(),
        b_line_ip: "10.89.2.1".into(),
        c_line_ip: "10.89.2.2".into(),
    };
    let id_mismatch = CLineReport {
        c: "wrong-id".parse().unwrap(),
        network_name: "hv-mismatch".into(),
        c_chain: c_existing.chain.clone(),
        b_line_ip: "10.89.3.1".into(),
        c_line_ip: "10.89.3.2".into(),
    };

    for forged in [other_line.clone(), id_mismatch] {
        send(
            &mut b1_ws,
            D::ReportCLines {
                lines: vec![new_line.clone(), forged],
            },
        )
        .await;
        until(&mut b1_ws, |f| matches!(f, S::Error { .. })).await;
        assert_eq!(
            l.device(c_existing.id()).await.line.as_deref(),
            Some("hv-existing")
        );
        let new_id = c_new.id().clone();
        assert!(
            l.app
                .tx(move |ctx| Device::find(ctx.db, &new_id))
                .await
                .unwrap()
                .is_none()
        );
    }

    // Even if the foreign C is revoked, b1 forging it must still reject the entire report.
    send(&mut a_ws, l.a.notice(&c_other)).await;
    until(&mut b1_ws, |f| matches!(f, S::Revocations { .. })).await;
    send(
        &mut b1_ws,
        D::ReportCLines {
            lines: vec![new_line, other_line],
        },
    )
    .await;
    until(&mut b1_ws, |f| matches!(f, S::Error { .. })).await;
    assert_eq!(
        l.device(c_existing.id()).await.line.as_deref(),
        Some("hv-existing")
    );
    let new_id = c_new.id().clone();
    assert!(
        l.app
            .tx(move |ctx| Device::find(ctx.db, &new_id))
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn the_network_view_shows_every_way_between_devices() {
    use hive_proto::{
        heartbeat::{NodeStatus, PeerLink, RoadMode},
        net::PathKind,
        ui::{NetworkView, RelayNodeKind},
    };
    let l = Lab::new().await;
    let names = ["b-one", "b-two", "c-sandbox"];
    let all = names.map(|n| l.a.child(n, Role::B));
    let mut lines = vec![];
    for d in &all {
        lines.push(l.connect(d).await);
    }
    let relayed = PathKind::PublicRelay {
        node: "p1".into(),
        uri: None,
    };
    l.app
        .tx(|ctx| {
            let listed = vec![hive_proto::envelope::RelayConfig {
                uri: "tcp://p1.example:11010".into(),
                secure: true,
                enabled: true,
                note: String::new(),
            }];
            crate::db::put(ctx.db, "system", "relay_nodes", &listed)
        })
        .await
        .unwrap();
    // Both ends of b-one ↔ b-two report; b-two still has the worse opinion.
    let reports = [
        (&all[0], Some((&all[1], PathKind::Direct, 12)), true),
        (&all[1], Some((&all[0], relayed.clone(), 40)), false),
        (&all[2], None, false),
    ];
    for (d, peer, public_up) in reports {
        let mut hb = operations::hb(d);
        if let Some((other, path, ms)) = peer {
            let net = &mut hb.road.networks[0];
            net.peers = vec![PeerLink {
                device: Some(other.id().clone()),
                ipv4: None,
                path,
                latency_ms: Some(ms),
                loss_pct: None,
            }];
            net.nodes = [
                ("tcp://p1.example:11010", public_up),
                // Taken off the owner's list a moment ago: still reported, no longer shown.
                ("tcp://gone.example:11010", true),
                ("tcp://hive.example.com:11010", true),
                ("tcp://hive.example.com:11020", false),
            ]
            .map(|(uri, up)| NodeStatus {
                uri: uri.into(),
                up,
                latency_ms: None,
            })
            .into();
        } else {
            hb.road.mode = RoadMode::Stopped;
            hb.road.desk_only = true;
            hb.road.networks.clear();
        }
        l.app
            .tx(move |ctx| crate::heartbeat::store(ctx, Device::load(ctx.db, &hb.device_id)?, hb))
            .await
            .unwrap();
    }
    let v: NetworkView = l.app.tx(|ctx| crate::network::view(ctx)).await.unwrap();
    let links: Vec<_> = v
        .links
        .iter()
        .map(|k| (k.a.as_str(), k.b.as_str(), k.path.clone(), k.latency_ms))
        .collect();
    assert_eq!(
        links,
        [
            ("b-one", "b-two", Some(relayed), Some(12)),
            ("b-one", "c-sandbox", None, None),
            ("b-two", "c-sandbox", None, None),
        ]
    );
    let nodes: Vec<_> = v
        .nodes
        .iter()
        .map(|n| (n.kind, n.name.as_str(), n.connected, n.expected))
        .collect();
    assert_eq!(
        nodes,
        [
            (RelayNodeKind::Public, "p1.example:11010", 1, 2),
            (RelayNodeKind::Introducer, "hive.example.com:11010", 2, 2),
            (RelayNodeKind::Standby, "hive.example.com:11020", 0, 2),
        ]
    );
    assert!(!v.fallback.enabled && v.fallback_retry_at.is_none());
}
