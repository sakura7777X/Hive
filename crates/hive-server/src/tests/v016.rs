use super::*;
use crate::{
    audit, db,
    geo::GeoLookup,
    inbox, lights, network,
    roster::{self, Device},
    ui_api,
};
use futures::future::BoxFuture;
use hive_proto::{
    device::{GeoHint, Light},
    envelope::{ErrorCode, MetaSetParams, RelayConfig, RelayNodesParams},
    grant::{AccessRequest, Approval, ApprovalDecision, RequestKind, RequestSyncParams},
    heartbeat::{NodeStatus, PeerLink},
    limits::RELAY_NODES_MAX,
    net::{PathKind, RoadAdmission},
    ui::{InboxState, NetworkView, RelayNodeKind, UiEvent, Viewer, ViewerVia},
    ws::CLineReport,
};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::atomic::{AtomicUsize, Ordering},
};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

fn viewer_of(agent: &Agent) -> Viewer {
    Viewer {
        device_id: agent.id().clone(),
        role: agent.b.role,
        name: agent.b.name.clone(),
        via: ViewerVia::Agent,
        can_sign: true,
        features: vec![],
    }
}

fn access_request(from: &Agent, to: &Agent, expires_at: i64) -> AccessRequest {
    AccessRequest {
        v: 1,
        id: new_nonce(),
        from: from.id().clone(),
        to: to.id().clone(),
        kind: RequestKind::Access {
            scopes: vec![hive_proto::policy::Capability::Exec],
            ttl_secs: 300,
        },
        reason: "test".into(),
        issued_at: now(),
        expires_at,
    }
}

async fn connect_from_ip(l: &Lab, agent: &Agent, xff: &str) -> Socket {
    let mut req = l.url.as_str().into_client_request().unwrap();
    req.headers_mut()
        .insert("x-forwarded-for", xff.parse().unwrap());
    let (mut ws, _) = connect_async(req).await.unwrap();
    let S::Challenge { nonce, .. } = recv(&mut ws).await else {
        panic!("expected challenge");
    };
    let sig = agent.key.sign_raw(&ws_auth_message(&nonce, agent.id()));
    send(
        &mut ws,
        D::Hello {
            chain: agent.chain.clone(),
            sig,
            agent_version: "1".into(),
            rollback_order: None,
            platform: Platform::Linux,
            hostname: "test".into(),
            peer_port: None,
        },
    )
    .await;
    assert!(matches!(
        recv(&mut ws).await,
        S::Welcome { device_id, .. } if &device_id == agent.id()
    ));
    ws
}

// ---------------------------------------------------------------------------
// A1: Stuck inbox requests & target local denial reporting
// ---------------------------------------------------------------------------

#[tokio::test]
async fn revoked_requester_or_target_expires_pending_requests_and_hides_from_counts() {
    let l = Lab::new().await;
    let mut a_ws = l.connect(&l.a).await;
    let x = l.a.child("owner", Role::X);
    let b1 = l.a.child("b-one", Role::B);
    let b2 = l.a.child("b-two", Role::B);
    let b3 = l.a.child("b-three", Role::B);
    let mut x_ws = l.connect(&x).await;
    let mut b1_ws = l.connect(&b1).await;
    let mut b2_ws = l.connect(&b2).await;
    let mut b3_ws = l.connect(&b3).await;

    // Submit three requests:
    // r1: b1 -> b2 (requester b1 will be revoked)
    // r2: b3 -> b2 (stays valid)
    // r3: b2 -> b3 (target b3 will be revoked)
    let submit = |sender: &Agent, target: &Agent| {
        let req = access_request(sender, target, now() + 3600);
        let signed = sender.key.sign(&req);
        (
            req,
            sender.letter(
                Recipient::Device(target.id().clone()),
                Action::RequestSubmit,
                &signed,
            ),
        )
    };
    let (r1, l1) = submit(&b1, &b2);
    let (r2, l2) = submit(&b3, &b2);
    let (r3, l3) = submit(&b2, &b3);
    for (ws, letter, idx) in [
        (&mut b1_ws, l1, 1),
        (&mut b3_ws, l2, 2),
        (&mut b2_ws, l3, 3),
    ] {
        send(
            ws,
            D::Send {
                client_ref: idx,
                letter,
                body_b64: None,
            },
        )
        .await;
        until(ws, |f| matches!(f, S::SendAck { .. })).await;
    }

    // Also insert an already-expired pending item directly (simulating existing DB data).
    let expired_req = access_request(&b2, &x, now() - 60);
    let expired_signed = b2.key.sign(&expired_req);
    let exp_item = hive_proto::ui::InboxItem {
        id: expired_req.id.clone(),
        from_name: "b-two".into(),
        to_name: "owner".into(),
        request: expired_req.clone(),
        signed: expired_signed,
        state: InboxState::Pending,
        cc_owner: true,
        received_at: now() - 120,
    };
    l.app
        .tx(move |ctx| db::put(ctx.db, "inbox", exp_item.id.as_str(), &exp_item))
        .await
        .unwrap();

    // Before revocations: owner sees 3 pending (r1, r2, r3) + 1 expired; pending_inbox == 3.
    let xv = viewer_of(&x);
    let summary = l
        .app
        .tx({
            let xv = xv.clone();
            move |ctx| ui_api::overview(ctx, &xv)
        })
        .await
        .unwrap();
    assert_eq!(summary.pending_inbox, 3);

    // Revoke requester b1.
    send(&mut a_ws, l.a.notice(&b1)).await;
    until(&mut x_ws, |f| matches!(f, S::Revocations { .. })).await;

    // r1 is now Expired in items(), excluded from b2's pending(), and excluded from pending_inbox.
    let (items, sync_b2, summary_after_b1) = l
        .app
        .tx({
            let xv = xv.clone();
            let b2_id = b2.id().clone();
            move |ctx| {
                Ok((
                    inbox::items(ctx.db, &xv.device_id, xv.role)?,
                    inbox::pending(ctx, &b2_id, RequestSyncParams::default(), now())?,
                    ui_api::overview(ctx, &xv)?,
                ))
            }
        })
        .await
        .unwrap();
    let state_of = |id: &hive_proto::Nonce| items.iter().find(|i| &i.id == id).unwrap().state;
    assert_eq!(state_of(&r1.id), InboxState::Expired);
    assert_eq!(state_of(&r2.id), InboxState::Pending);
    assert_eq!(state_of(&r3.id), InboxState::Pending);
    assert_eq!(state_of(&expired_req.id), InboxState::Expired);
    assert_eq!(sync_b2.len(), 1);
    assert_eq!(sync_b2[0].signed.decode_unverified().unwrap().id, r2.id);
    assert_eq!(summary_after_b1.pending_inbox, 2);

    // Revoke b3 (both target of r3 and requester of r2).
    send(&mut a_ws, l.a.notice(&b3)).await;
    until(&mut x_ws, |f| matches!(f, S::Revocations { .. })).await;

    let (items, sync_b2, sync_b3, summary_after_b3) = l
        .app
        .tx({
            let xv = xv.clone();
            let b2_id = b2.id().clone();
            let b3_id = b3.id().clone();
            move |ctx| {
                Ok((
                    inbox::items(ctx.db, &xv.device_id, xv.role)?,
                    inbox::pending(ctx, &b2_id, RequestSyncParams::default(), now())?,
                    inbox::pending(ctx, &b3_id, RequestSyncParams::default(), now())?,
                    ui_api::overview(ctx, &xv)?,
                ))
            }
        })
        .await
        .unwrap();
    assert!(items.iter().all(|i| i.state == InboxState::Expired));
    assert!(sync_b2.is_empty());
    assert!(sync_b3.is_empty());
    assert_eq!(summary_after_b3.pending_inbox, 0);

    // Delete b2 record completely from DB to verify missing device also yields Expired.
    let (r4, l4) = submit(&l.a, &x);
    send(
        &mut a_ws,
        D::Send {
            client_ref: 9,
            letter: l4,
            body_b64: None,
        },
    )
    .await;
    until(&mut a_ws, |f| matches!(f, S::SendAck { .. })).await;
    let r4_id = r4.id.clone();
    let x_id = x.id().clone();
    let (items_after_delete, sync_x) = l
        .app
        .tx(move |ctx| {
            ctx.db.execute(
                "DELETE FROM records WHERE bucket='device' AND id=?1",
                ["admin"],
            )?;
            Ok((
                inbox::items(ctx.db, &x_id, Role::X)?,
                inbox::pending(ctx, &x_id, RequestSyncParams::default(), now())?,
            ))
        })
        .await
        .unwrap();
    assert_eq!(
        items_after_delete
            .iter()
            .find(|i| i.id == r4_id)
            .unwrap()
            .state,
        InboxState::Expired
    );
    assert!(sync_x.is_empty());
    drop((b2_ws, b3_ws));
}

#[tokio::test]
async fn target_denial_letter_to_server_enforces_target_signature_and_deny_only() {
    let l = Lab::new().await;
    let _a_ws = l.connect(&l.a).await;
    let x = l.a.child("owner", Role::X);
    let b1 = l.a.child("requester", Role::B);
    let b2 = l.a.child("target", Role::B);
    let mut x_ws = l.connect(&x).await;
    let mut b1_ws = l.connect(&b1).await;
    let mut b2_ws = l.connect(&b2).await;

    let req = access_request(&b1, &b2, now() + 3600);
    let signed_req = b1.key.sign(&req);
    send(
        &mut b1_ws,
        D::Send {
            client_ref: 1,
            letter: b1.letter(
                Recipient::Device(b2.id().clone()),
                Action::RequestSubmit,
                &signed_req,
            ),
            body_b64: None,
        },
    )
    .await;
    until(&mut b1_ws, |f| matches!(f, S::SendAck { .. })).await;

    let mk_approval = |signer: &Agent, decision: ApprovalDecision| {
        signer.key.sign(&Approval {
            v: 1,
            id: new_nonce(),
            request_id: req.id.clone(),
            target: b2.id().clone(),
            requester: b1.id().clone(),
            approver: signer.id().clone(),
            decision,
            issued_at: now(),
            expires_at: now() + 600,
        })
    };

    // 1. Target sending Approve via to: "server" MUST be rejected.
    let approve = mk_approval(
        &b2,
        ApprovalDecision::Approve {
            scopes: vec![hive_proto::policy::Capability::Exec],
            ttl_secs: 300,
        },
    );
    let reply = desk_reply(&mut b2_ws, &b2, Action::RequestDecide, json!(approve)).await;
    assert!(!reply.ok);
    assert_eq!(reply.error.unwrap().code, ErrorCode::Forbidden);

    // 2. Non-target (even owner X!) sending Deny via to: "server" MUST be rejected.
    let x_deny = mk_approval(
        &x,
        ApprovalDecision::Deny {
            note: String::new(),
        },
    );
    let reply = desk_reply(&mut x_ws, &x, Action::RequestDecide, json!(x_deny)).await;
    assert!(!reply.ok);

    // 3. Requester sending Deny via to: "server" MUST be rejected.
    let b1_deny = mk_approval(
        &b1,
        ApprovalDecision::Deny {
            note: String::new(),
        },
    );
    let reply = desk_reply(&mut b1_ws, &b1, Action::RequestDecide, json!(b1_deny)).await;
    assert!(!reply.ok);

    // 4. Target sending Deny with an invalid signature (signed by b1) MUST be rejected.
    let bad_sig = b1.key.sign(&Approval {
        v: 1,
        id: new_nonce(),
        request_id: req.id.clone(),
        target: b2.id().clone(),
        requester: b1.id().clone(),
        approver: b2.id().clone(),
        decision: ApprovalDecision::Deny {
            note: String::new(),
        },
        issued_at: now(),
        expires_at: now() + 600,
    });
    let reply = desk_reply(&mut b2_ws, &b2, Action::RequestDecide, json!(bad_sig)).await;
    assert!(!reply.ok);

    // 5. Other non-server actions (e.g. StatusGet) to "server" MUST remain rejected.
    let reply = desk_reply(&mut b2_ws, &b2, Action::StatusGet, json!({})).await;
    assert!(!reply.ok);

    // Request is still Pending after all rejected attempts.
    let xv = viewer_of(&x);
    let before = l
        .app
        .tx({
            let xv = xv.clone();
            move |ctx| ui_api::overview(ctx, &xv)
        })
        .await
        .unwrap();
    assert_eq!(before.pending_inbox, 1);

    // 6. Target sending a valid signed Deny to "server" succeeds and marks Denied.
    let valid_deny = mk_approval(
        &b2,
        ApprovalDecision::Deny {
            note: "busy".into(),
        },
    );
    let reply = desk_reply(&mut b2_ws, &b2, Action::RequestDecide, json!(valid_deny)).await;
    assert!(reply.ok);

    let (items, after) = l
        .app
        .tx({
            let xv = xv.clone();
            move |ctx| {
                Ok((
                    inbox::items(ctx.db, &xv.device_id, xv.role)?,
                    ui_api::overview(ctx, &xv)?,
                ))
            }
        })
        .await
        .unwrap();
    assert_eq!(items[0].state, InboxState::Denied);
    assert_eq!(after.pending_inbox, 0);

    // 7. Re-denying an already-denied request is rejected.
    let again = mk_approval(
        &b2,
        ApprovalDecision::Deny {
            note: String::new(),
        },
    );
    let reply = desk_reply(&mut b2_ws, &b2, Action::RequestDecide, json!(again)).await;
    assert!(!reply.ok);
}

// ---------------------------------------------------------------------------
// A2: Device location via offline GeoIP + owner manual override
// ---------------------------------------------------------------------------

struct FakeGeo {
    ips: HashMap<IpAddr, GeoHint>,
    hosts: HashMap<String, IpAddr>,
    lookups: AtomicUsize,
}

impl GeoLookup for FakeGeo {
    fn lookup(&self, ip: IpAddr) -> Option<GeoHint> {
        self.lookups.fetch_add(1, Ordering::Relaxed);
        self.ips.get(&ip).cloned()
    }

    fn resolve(&self, host: &str) -> BoxFuture<'_, Option<IpAddr>> {
        let ip = self.hosts.get(host).copied();
        Box::pin(async move { ip })
    }
}

#[tokio::test]
async fn device_location_lookup_override_reset_vps_domain_and_noop_on_same_location() {
    let sydney_ip: IpAddr = "1.1.1.1".parse().unwrap();
    let tokyo_ip: IpAddr = "8.8.8.8".parse().unwrap();
    let vps_ip: IpAddr = "9.9.9.9".parse().unwrap();
    let sydney = GeoHint {
        label: "Sydney, AU".into(),
        lat_milli: -33_868,
        lon_milli: 151_209,
        auto: true,
    };
    let tokyo = GeoHint {
        label: "Tokyo, JP".into(),
        lat_milli: 35_689,
        lon_milli: 139_692,
        auto: true,
    };
    let frankfurt = GeoHint {
        label: "Frankfurt, DE".into(),
        lat_milli: 50_110,
        lon_milli: 8_682,
        auto: true,
    };
    let geo = Arc::new(FakeGeo {
        ips: HashMap::from([
            (sydney_ip, sydney.clone()),
            (tokyo_ip, tokyo.clone()),
            (vps_ip, frankfurt.clone()),
        ]),
        hosts: HashMap::from([("hive.example.com".into(), vps_ip)]),
        lookups: AtomicUsize::new(0),
    });

    let (mut app, a, root, update, road) = Lab::offline_parts().await;
    Arc::get_mut(&mut app).unwrap().geo = geo.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/api/v1/device/ws", listener.local_addr().unwrap());
    let router = router(app.clone());
    let service = router.clone();
    let task = tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });
    let l = Lab {
        app,
        router,
        root,
        a,
        update,
        road,
        url,
        task,
    };

    let mut a_ws = l.connect(&l.a).await;
    let b = l.a.child("worker", Role::B);
    let s = l.a.child("vps", Role::S);

    let mut events = l.app.events.subscribe();

    // 1. Device connects from public IP -> auto location set + UiEvent::Device emitted.
    let _b_ws = connect_from_ip(&l, &b, "1.1.1.1").await;
    let stored = l.device(b.id()).await;
    assert_eq!(stored.auto_location.as_ref(), Some(&sydney));
    assert_eq!(stored.meta.location, None);
    assert_eq!(lights::view(&stored, 0).meta.location, Some(sydney.clone()));

    // Verify the IP address itself is NEVER persisted in the DB record.
    let raw_doc: String = l
        .app
        .tx({
            let id = b.id().to_string();
            move |ctx| {
                Ok(ctx.db.query_row(
                    "SELECT doc FROM records WHERE bucket='device' AND id=?1",
                    [id],
                    |r| r.get(0),
                )?)
            }
        })
        .await
        .unwrap();
    assert!(!raw_doc.contains("1.1.1.1"));

    // Drain events and confirm Device event was broadcast on first lookup.
    let mut saw_device_event = false;
    while let Ok(ev) = events.try_recv() {
        if let UiEvent::Device { device } = ev
            && &device.device_id == b.id()
            && device.meta.location == Some(sydney.clone())
        {
            saw_device_event = true;
        }
    }
    assert!(saw_device_event);

    // 2. Reconnect from the SAME IP -> unchanged location must NOT broadcast UiEvent::Device.
    let _b_ws = connect_from_ip(&l, &b, "1.1.1.1").await;
    while let Ok(ev) = events.try_recv() {
        assert!(
            !matches!(ev, UiEvent::Device { ref device } if &device.device_id == b.id()),
            "unchanged location should not broadcast UiEvent::Device"
        );
    }

    // 3. Reconnect from a private IP or lookup miss -> keeps existing location untouched.
    let _b_ws = connect_from_ip(&l, &b, "192.168.1.42").await;
    assert_eq!(
        l.device(b.id()).await.effective_location(),
        Some(sydney.clone())
    );
    let _b_ws = connect_from_ip(&l, &b, "4.2.2.1").await; // miss
    assert_eq!(
        l.device(b.id()).await.effective_location(),
        Some(sydney.clone())
    );

    // 4. VPS (Role::S) connects from private IP (127.0.0.1) -> resolves desk domain -> Frankfurt.
    let _s_ws = connect_from_ip(&l, &s, "127.0.0.1").await;
    assert_eq!(
        l.device(s.id()).await.effective_location(),
        Some(frankfurt.clone())
    );

    // 5. Validation on manual location via meta.set.
    for bad in [
        GeoHint {
            label: "   ".into(),
            lat_milli: 0,
            lon_milli: 0,
            auto: false,
        },
        GeoHint {
            label: "x".repeat(81),
            lat_milli: 0,
            lon_milli: 0,
            auto: false,
        },
        GeoHint {
            label: "Nowhere".into(),
            lat_milli: 90_001,
            lon_milli: 0,
            auto: false,
        },
        GeoHint {
            label: "Nowhere".into(),
            lat_milli: -90_001,
            lon_milli: 0,
            auto: false,
        },
        GeoHint {
            label: "Nowhere".into(),
            lat_milli: 0,
            lon_milli: 180_001,
            auto: false,
        },
        GeoHint {
            label: "Nowhere".into(),
            lat_milli: 0,
            lon_milli: -180_001,
            auto: false,
        },
    ] {
        let reply = desk_reply(
            &mut a_ws,
            &l.a,
            Action::MetaSet,
            json!(MetaSetParams {
                device: b.id().clone(),
                name: None,
                note: None,
                avatar: None,
                location: Some(bad),
                prefer_desk: None,
            }),
        )
        .await;
        assert!(!reply.ok);
        assert_eq!(reply.error.unwrap().code, ErrorCode::Invalid);
    }

    // 6. Valid manual location overrides IP location; auto_location stays stored separately.
    let manual = GeoHint {
        label: "Home Office".into(),
        lat_milli: 37_775,
        lon_milli: -122_419,
        auto: false,
    };
    assert!(
        desk(
            &mut a_ws,
            &l.a,
            Action::MetaSet,
            json!(MetaSetParams {
                device: b.id().clone(),
                name: None,
                note: None,
                avatar: None,
                location: Some(manual.clone()),
                prefer_desk: None,
            }),
        )
        .await
    );
    let stored = l.device(b.id()).await;
    assert_eq!(stored.meta.location, Some(manual.clone()));
    assert_eq!(stored.auto_location, Some(sydney.clone()));
    assert_eq!(lights::view(&stored, 0).meta.location, Some(manual.clone()));

    // 7. Reconnect from Tokyo IP while manual override is active: updates auto_location silently
    // without overriding effective location.
    let _b_ws = connect_from_ip(&l, &b, "8.8.8.8").await;
    let stored = l.device(b.id()).await;
    assert_eq!(stored.meta.location, Some(manual.clone()));
    assert_eq!(stored.auto_location, Some(tokyo.clone()));
    assert_eq!(lights::view(&stored, 0).meta.location, Some(manual));

    // 8. Owner sets auto: true (rest of fields ignored) -> removes manual override, falls back to Tokyo!
    assert!(
        desk(
            &mut a_ws,
            &l.a,
            Action::MetaSet,
            json!(MetaSetParams {
                device: b.id().clone(),
                name: None,
                note: None,
                avatar: None,
                location: Some(GeoHint {
                    label: String::new(),
                    lat_milli: 999_999,
                    lon_milli: 999_999,
                    auto: true,
                }),
                prefer_desk: None,
            }),
        )
        .await
    );
    let stored = l.device(b.id()).await;
    assert_eq!(stored.meta.location, None);
    assert_eq!(stored.auto_location, Some(tokyo.clone()));
    assert_eq!(lights::view(&stored, 0).meta.location, Some(tokyo));

    // Missing mmdb file quietly skips lookups.
    let missing = crate::geo::MmdbLookup::new(std::path::PathBuf::from(
        "nonexistent-hive-geo-db-file.mmdb",
    ));
    assert_eq!(missing.lookup(sydney_ip), None);
}

// ---------------------------------------------------------------------------
// A3: Relay nodes list (DB storage, validation, filtering, push, network view, audit)
// ---------------------------------------------------------------------------

/// One 30 MB file kept a computer away from the desk: every reconnect sent it again.
#[tokio::test]
async fn a_file_that_breaks_the_connection_is_not_sent_again_and_the_sender_hears() {
    let l = Lab::new().await;
    let b = l.a.child("worker", Role::B);
    let mut from = l.connect(&b).await;
    let to = l.connect(&l.a).await;
    let offline = async |ws: Socket| {
        drop(ws);
        timeout(Duration::from_secs(3), async {
            while l.app.live.lock().unwrap().contains_key(l.a.id()) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    };
    offline(to).await;
    let params = json!({"folder":{"kind":"public"},"path":"big","size":4,"sha256":"00"});
    let letter = b.writer().letter(
        Recipient::Device(l.a.id().clone()),
        Action::FilesPut,
        &params,
        now(),
        60,
        None,
        Some("00".into()),
    );
    let nonce = letter.envelope.decode_unverified().unwrap().id;
    send(
        &mut from,
        D::Send {
            client_ref: 5,
            letter,
            body_b64: Some("AAAA".into()),
        },
    )
    .await;
    let S::SendAck { relay_id, .. } = until(&mut from, |f| matches!(f, S::SendAck { .. })).await
    else {
        unreachable!()
    };
    crate::mailbox::undelivered(&l.app, relay_id).await.unwrap();
    let S::DeskReply { client_ref, reply } =
        until(&mut from, |f| matches!(f, S::DeskReply { .. })).await
    else {
        unreachable!()
    };
    assert!(client_ref == 5 && !reply.ok && reply.in_reply_to == nonce);
    assert_eq!(reply.error.unwrap().code, ErrorCode::Unavailable);
    assert!(l.app.uploads.lock().unwrap().is_empty());
    let left: u32 = l
        .app
        .tx(|ctx| {
            Ok(ctx
                .db
                .query_row("SELECT count(*) FROM mail", [], |r| r.get(0))?)
        })
        .await
        .unwrap();
    assert_eq!(left, 0);
    // A second report about the same file changes nothing.
    crate::mailbox::undelivered(&l.app, relay_id).await.unwrap();
}

#[tokio::test]
async fn relay_nodes_validation_permissions_push_filtering_network_and_audit() {
    let (mut app, a, root, update, road) = Lab::offline_parts().await;
    Arc::get_mut(&mut app).unwrap().config.road = toml::from_str(
        r#"peers = [
            { uri = "tcp://init-secure.example:11010", secure = true, public_key = "pinned-key" },
            { uri = "tcp://init-plain.example:11010", secure = false }
        ]"#,
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/api/v1/device/ws", listener.local_addr().unwrap());
    let router = router(app.clone());
    let service = router.clone();
    let task = tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });
    let l = Lab {
        app,
        router,
        root,
        a,
        update,
        road,
        url,
        task,
    };

    let mut a_ws = l.connect(&l.a).await;
    let x = l.a.child("owner", Role::X);
    let b = l.a.child("worker", Role::B);
    let offline_b = l.a.child("offline", Role::B);
    let mut x_ws = l.connect(&x).await;
    let mut b_ws = l.connect(&b).await;

    // Initial config in Credential mode: only init-secure (with preserved public_key) distributed.
    let init_peers = &l.device(b.id()).await.assignment.unwrap().peers;
    assert!(
        init_peers
            .iter()
            .any(|p| p.uri == "tcp://init-secure.example:11010"
                && p.public_key.as_deref() == Some("pinned-key"))
    );
    assert!(
        !init_peers
            .iter()
            .any(|p| p.uri == "tcp://init-plain.example:11010")
    );

    // Non-A/X role (B) is refused with Forbidden.
    let reply = desk_reply(
        &mut b_ws,
        &b,
        Action::RelayNodes,
        json!(RelayNodesParams { nodes: vec![] }),
    )
    .await;
    assert!(!reply.ok);
    assert_eq!(reply.error.unwrap().code, ErrorCode::Forbidden);

    // Validation failures return Invalid and leave stored list unchanged.
    let node = |uri: &str| RelayConfig {
        uri: uri.into(),
        secure: true,
        enabled: true,
        note: String::new(),
    };
    let too_many: Vec<RelayConfig> = (0..=RELAY_NODES_MAX)
        .map(|i| node(&format!("tcp://r{i}.example:11010")))
        .collect();
    let bad_lists = vec![
        too_many,
        vec![node("http://relay.example:11010")],
        vec![node("https://relay.example:11010")],
        vec![node("tcp://:11010")],
        vec![node("tcp:///path")],
        vec![node("tcp:relay.example:11010")],
        vec![node("tcp://user@relay.example:11010")],
        vec![node("tcp://user:pass@relay.example:11010")],
        vec![node("tcp://@relay.example:11010")],
        vec![node("tcp://relay.example:11010?k=v")],
        vec![node("tcp://relay.example:11010#frag")],
        vec![node(" tcp://relay.example:11010")],
        vec![node("tcp://hive.example.com:11010")],
        vec![node("tcp://HIVE.EXAMPLE.COM.:11010")],
        vec![
            node("tcp://dup.example:11010"),
            node("TCP://DUP.EXAMPLE:11010"),
        ],
        vec![RelayConfig {
            uri: "tcp://note.example:11010".into(),
            secure: true,
            enabled: true,
            note: "a".repeat(201),
        }],
    ];
    for nodes in bad_lists {
        let reply = desk_reply(
            &mut x_ws,
            &x,
            Action::RelayNodes,
            json!(RelayNodesParams { nodes }),
        )
        .await;
        assert!(!reply.ok);
        assert_eq!(reply.error.unwrap().code, ErrorCode::Invalid);
    }

    // Valid update from X exercising all 7 schemes, path on wss, disabled, insecure, 200-char note,
    // and keeping init-secure.example so its public_key is preserved.
    let updated = vec![
        RelayConfig {
            uri: "tcp://init-secure.example:11010".into(),
            secure: true,
            enabled: true,
            note: "pinned".into(),
        },
        RelayConfig {
            uri: "udp://u.example:11010".into(),
            secure: true,
            enabled: false,
            note: "disabled node".into(),
        },
        RelayConfig {
            uri: "wss://w.example:443/ws".into(),
            secure: false,
            enabled: true,
            note: "plain only".into(),
        },
        RelayConfig {
            uri: "ws://w2.example:80/ws".into(),
            secure: true,
            enabled: true,
            note: "x".repeat(200),
        },
        RelayConfig {
            uri: "quic://q.example:11012".into(),
            secure: true,
            enabled: true,
            note: String::new(),
        },
        RelayConfig {
            uri: "txt://relays.example".into(),
            secure: true,
            enabled: true,
            note: String::new(),
        },
        RelayConfig {
            uri: "srv://relays.example".into(),
            secure: true,
            enabled: true,
            note: String::new(),
        },
    ];
    assert!(
        desk(
            &mut x_ws,
            &x,
            Action::RelayNodes,
            json!(RelayNodesParams {
                nodes: updated.clone()
            }),
        )
        .await
    );

    // Online device b receives pushed ServerFrame::Assignments immediately!
    let S::Assignments { assignments } =
        until(&mut b_ws, |f| matches!(f, S::Assignments { .. })).await
    else {
        unreachable!()
    };
    let uris: Vec<&str> = assignments[0]
        .peers
        .iter()
        .map(|p| p.uri.as_str())
        .collect();
    assert!(uris.contains(&"tcp://init-secure.example:11010"));
    assert!(
        assignments[0]
            .peers
            .iter()
            .any(|p| p.uri == "tcp://init-secure.example:11010"
                && p.public_key.as_deref() == Some("pinned-key"))
    );
    assert!(uris.contains(&"ws://w2.example:80/ws"));
    assert!(uris.contains(&"quic://q.example:11012"));
    assert!(uris.contains(&"txt://relays.example"));
    assert!(uris.contains(&"srv://relays.example"));
    // Disabled and non-secure nodes are NOT distributed in Credential mode.
    assert!(!uris.contains(&"udp://u.example:11010"));
    assert!(!uris.contains(&"wss://w.example:443/ws"));

    // Offline device gets the updated list in Welcome on connect.
    let mut off_ws = l.hello(&offline_b, true).await;
    let S::Welcome { assignments, .. } = recv(&mut off_ws).await else {
        panic!("expected welcome");
    };
    assert!(
        assignments[0]
            .peers
            .iter()
            .any(|p| p.uri == "quic://q.example:11012")
    );
    assert!(
        !assignments[0]
            .peers
            .iter()
            .any(|p| p.uri == "wss://w.example:443/ws")
    );

    // Heartbeat from b reporting init-secure + VPS nodes + stale wss node.
    let mut hb = operations::hb(&b);
    hb.road.networks[0].nodes = vec![
        NodeStatus {
            uri: "tcp://init-secure.example:11010".into(),
            up: true,
            latency_ms: Some(15),
        },
        NodeStatus {
            uri: "wss://w.example:443/ws".into(),
            up: true,
            latency_ms: Some(20),
        },
        NodeStatus {
            uri: "tcp://hive.example.com:11010".into(),
            up: true,
            latency_ms: None,
        },
        NodeStatus {
            uri: "tcp://hive.example.com:11020".into(),
            up: false,
            latency_ms: None,
        },
    ];
    l.app
        .tx(move |ctx| crate::heartbeat::store(ctx, Device::load(ctx.db, &hb.device_id)?, hb))
        .await
        .unwrap();

    // network::view lists ALL configured nodes (including disabled & unusable in credential mode)
    // plus VPS's two nodes.
    let net: NetworkView = l.app.tx(|ctx| network::view(ctx)).await.unwrap();
    let find_node = |uri: &str| net.nodes.iter().find(|n| n.uri == uri).unwrap();
    let n_sec = find_node("tcp://init-secure.example:11010");
    assert!(n_sec.enabled && n_sec.secure && n_sec.note == "pinned");
    assert_eq!(
        (n_sec.connected, n_sec.expected, n_sec.seen.len()),
        (1, 1, 1)
    );

    let n_dis = find_node("udp://u.example:11010");
    assert!(!n_dis.enabled && n_dis.secure && n_dis.note == "disabled node");
    assert_eq!(
        (n_dis.connected, n_dis.expected, n_dis.seen.len()),
        (0, 0, 0)
    );

    let n_plain = find_node("wss://w.example:443/ws");
    assert!(n_plain.enabled && !n_plain.secure && n_plain.note == "plain only");
    assert_eq!(
        (n_plain.connected, n_plain.expected, n_plain.seen.len()),
        (0, 0, 0)
    );

    assert_eq!(
        find_node("tcp://hive.example.com:11010").kind,
        RelayNodeKind::Introducer
    );
    assert_eq!(
        find_node("tcp://hive.example.com:11020").kind,
        RelayNodeKind::Standby
    );

    // Switch to Shared admission: now wss://w.example:443/ws IS distributed, udp (disabled) is NOT.
    l.app
        .tx(move |ctx| {
            db::put(ctx.db, "system", "admission", &RoadAdmission::Shared)?;
            Ok(())
        })
        .await
        .unwrap();
    assert!(
        desk(
            &mut a_ws,
            &l.a,
            Action::RelayNodes,
            json!(RelayNodesParams { nodes: updated }),
        )
        .await
    );
    let S::Assignments { assignments } =
        until(&mut b_ws, |f| matches!(f, S::Assignments { .. })).await
    else {
        unreachable!()
    };
    let shared_uris: Vec<&str> = assignments[0]
        .peers
        .iter()
        .map(|p| p.uri.as_str())
        .collect();
    assert!(shared_uris.contains(&"wss://w.example:443/ws"));
    assert!(!shared_uris.contains(&"udp://u.example:11010"));

    // Audit log recorded the relay.nodes updates.
    let events = l
        .app
        .tx(|ctx| audit::page(ctx.db, audit::Filter::default()))
        .await
        .unwrap()
        .events;
    assert!(
        events
            .iter()
            .any(|e| e.summary.contains("Relay nodes updated") && e.actor.as_ref() == Some(x.id()))
    );
}

// ---------------------------------------------------------------------------
// A4: Force traffic through front desk (`prefer_desk`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn prefer_desk_permissions_roster_links_card_path_and_green_light() {
    let l = Lab::new().await;
    let mut a_ws = l.connect(&l.a).await;
    let b1 = l.a.child("b-one", Role::B);
    let b2 = l.a.child("b-two", Role::B);
    let s = l.a.child("vps", Role::S);
    let c = b1.child("client-c", Role::C);
    let mut b1_ws = l.connect(&b1).await;
    let mut b2_ws = l.connect(&b2).await;
    let _s_ws = l.connect(&s).await;

    // Register C via B1's C-line report.
    send(
        &mut b1_ws,
        D::ReportCLines {
            lines: vec![CLineReport {
                c: c.id().clone(),
                network_name: "hv-line-1".into(),
                c_chain: c.chain.clone(),
                b_line_ip: "10.89.1.1".into(),
                c_line_ip: "10.89.1.2".into(),
            }],
        },
    )
    .await;
    // Give the C-line report transaction time to commit (sync via UiQuery).
    send(
        &mut b1_ws,
        D::UiQuery {
            query_ref: 1,
            path: "/ui/v1/me".into(),
        },
    )
    .await;
    until(&mut b1_ws, |f| {
        matches!(f, S::UiAnswer { query_ref: 1, .. })
    })
    .await;

    // 1. Permission check: Role::B cannot call meta.set with prefer_desk.
    let reply = desk_reply(
        &mut b1_ws,
        &b1,
        Action::MetaSet,
        json!(MetaSetParams {
            device: b1.id().clone(),
            name: None,
            note: None,
            avatar: None,
            location: None,
            prefer_desk: Some(true),
        }),
    )
    .await;
    assert!(!reply.ok);
    assert_eq!(reply.error.unwrap().code, ErrorCode::Forbidden);

    // 2. Rejected with Invalid for Role::S and Role::C.
    for target_id in [s.id(), c.id()] {
        let reply = desk_reply(
            &mut a_ws,
            &l.a,
            Action::MetaSet,
            json!(MetaSetParams {
                device: target_id.clone(),
                name: None,
                note: None,
                avatar: None,
                location: None,
                prefer_desk: Some(true),
            }),
        )
        .await;
        assert!(!reply.ok);
        assert_eq!(reply.error.unwrap().code, ErrorCode::Invalid);
    }

    // 3. Enable prefer_desk on b1 (main-net B).
    assert!(
        desk(
            &mut a_ws,
            &l.a,
            Action::MetaSet,
            json!(MetaSetParams {
                device: b1.id().clone(),
                name: None,
                note: None,
                avatar: None,
                location: None,
                prefer_desk: Some(true),
            }),
        )
        .await
    );

    // Broadcast Directory to peer b2: b1 has ipv4 == None, while b2 and admin keep their IPs.
    let S::Directory { peers: b2_peers } =
        until(&mut b2_ws, |f| {
            matches!(f, S::Directory { peers } if peers.iter().any(|p| &p.device_id == b1.id() && p.ipv4.is_none()))
        })
        .await
    else {
        unreachable!()
    };
    assert!(
        b2_peers
            .iter()
            .find(|p| &p.device_id == b1.id())
            .unwrap()
            .ipv4
            .is_none()
    );
    assert!(
        b2_peers
            .iter()
            .find(|p| &p.device_id == b2.id())
            .unwrap()
            .ipv4
            .is_some()
    );
    assert!(
        b2_peers
            .iter()
            .find(|p| &p.device_id == l.a.id())
            .unwrap()
            .ipv4
            .is_some()
    );

    // Broadcast Directory to b1 itself: ALL peers have ipv4 == None!
    let S::Directory { peers: b1_peers } = until(
        &mut b1_ws,
        |f| matches!(f, S::Directory { peers } if peers.iter().all(|p| p.ipv4.is_none())),
    )
    .await
    else {
        unreachable!()
    };
    assert!(!b1_peers.is_empty());
    assert!(b1_peers.iter().all(|p| p.ipv4.is_none()));

    // Welcome on reconnect for b1: ALL peers have ipv4 == None.
    let mut b1_re = l.hello(&b1, true).await;
    let S::Welcome {
        directory: b1_welcome,
        ..
    } = recv(&mut b1_re).await
    else {
        panic!("expected welcome");
    };
    assert!(b1_welcome.iter().all(|p| p.ipv4.is_none()));

    // Welcome on reconnect for b2: b1 has ipv4 == None, others have Some.
    let mut b2_re = l.hello(&b2, true).await;
    let S::Welcome {
        directory: b2_welcome,
        ..
    } = recv(&mut b2_re).await
    else {
        panic!("expected welcome");
    };
    assert!(
        b2_welcome
            .iter()
            .find(|p| &p.device_id == b1.id())
            .unwrap()
            .ipv4
            .is_none()
    );
    assert!(
        b2_welcome
            .iter()
            .find(|p| &p.device_id == b2.id())
            .unwrap()
            .ipv4
            .is_some()
    );

    // 4. Heartbeats with Direct / Fallback paths:
    //    - b1 (prefer_desk): card path is None, prefer_desk is true, light stays Green!
    //    - network links touching b1 have path == None (and latency_ms == None)
    //    - link between admin and b2 still shows Direct.
    let reports = [
        (
            &b1,
            vec![
                PeerLink {
                    device: Some(b2.id().clone()),
                    ipv4: None,
                    path: PathKind::Direct,
                    latency_ms: Some(8),
                    loss_pct: Some(0.0),
                },
                PeerLink {
                    device: Some(l.a.id().clone()),
                    ipv4: None,
                    path: PathKind::Fallback,
                    latency_ms: Some(90),
                    loss_pct: None,
                },
            ],
        ),
        (
            &b2,
            vec![
                PeerLink {
                    device: Some(b1.id().clone()),
                    ipv4: None,
                    path: PathKind::Direct,
                    latency_ms: Some(8),
                    loss_pct: Some(0.0),
                },
                PeerLink {
                    device: Some(l.a.id().clone()),
                    ipv4: None,
                    path: PathKind::Direct,
                    latency_ms: Some(5),
                    loss_pct: Some(0.0),
                },
            ],
        ),
        (
            &l.a,
            vec![
                PeerLink {
                    device: Some(b1.id().clone()),
                    ipv4: None,
                    path: PathKind::Fallback,
                    latency_ms: Some(90),
                    loss_pct: None,
                },
                PeerLink {
                    device: Some(b2.id().clone()),
                    ipv4: None,
                    path: PathKind::Direct,
                    latency_ms: Some(5),
                    loss_pct: Some(0.0),
                },
            ],
        ),
    ];
    for (agent, peers) in reports {
        let mut hb = operations::hb(agent);
        hb.road.networks[0].peers = peers;
        l.app
            .tx(move |ctx| crate::heartbeat::store(ctx, Device::load(ctx.db, &hb.device_id)?, hb))
            .await
            .unwrap();
    }

    let b1_view = lights::view(&l.device(b1.id()).await, 0);
    assert!(b1_view.prefer_desk);
    assert_eq!(b1_view.path, None);
    assert_eq!(b1_view.light, Light::Green);
    assert_eq!(b1_view.light_reason, None);

    // Even if b1's only reported path is Fallback/Unreachable, light stays Green under prefer_desk.
    let mut b1_hb = operations::hb(&b1);
    b1_hb.road.networks[0].peers = vec![PeerLink {
        device: Some(b2.id().clone()),
        ipv4: None,
        path: PathKind::Fallback,
        latency_ms: Some(120),
        loss_pct: None,
    }];
    l.app
        .tx(move |ctx| crate::heartbeat::store(ctx, Device::load(ctx.db, &b1_hb.device_id)?, b1_hb))
        .await
        .unwrap();
    let b1_view = lights::view(&l.device(b1.id()).await, 0);
    assert_eq!(b1_view.path, None);
    assert_eq!(b1_view.light, Light::Green);

    let net: NetworkView = l.app.tx(|ctx| network::view(ctx)).await.unwrap();
    let link = |x: &DeviceId, y: &DeviceId| {
        net.links
            .iter()
            .find(|k| (&k.a == x && &k.b == y) || (&k.a == y && &k.b == x))
            .unwrap()
    };
    let l_b1_b2 = link(b1.id(), b2.id());
    assert_eq!(l_b1_b2.path, None);
    assert_eq!(l_b1_b2.latency_ms, None);
    let l_a_b1 = link(l.a.id(), b1.id());
    assert_eq!(l_a_b1.path, None);
    let l_a_b2 = link(l.a.id(), b2.id());
    assert_eq!(l_a_b2.path, Some(PathKind::Direct));

    // 5. Toggle prefer_desk OFF -> roster restores IPs for both b1 and peers!
    assert!(
        desk(
            &mut a_ws,
            &l.a,
            Action::MetaSet,
            json!(MetaSetParams {
                device: b1.id().clone(),
                name: None,
                note: None,
                avatar: None,
                location: None,
                prefer_desk: Some(false),
            }),
        )
        .await
    );
    let S::Directory { peers: b1_restored } = until(
        &mut b1_re,
        |f| matches!(f, S::Directory { peers } if peers.iter().any(|p| p.ipv4.is_some())),
    )
    .await
    else {
        unreachable!()
    };
    assert!(
        b1_restored
            .iter()
            .find(|p| &p.device_id == b1.id())
            .unwrap()
            .ipv4
            .is_some()
    );
    assert!(
        b1_restored
            .iter()
            .find(|p| &p.device_id == b2.id())
            .unwrap()
            .ipv4
            .is_some()
    );
    let S::Directory { peers: b2_restored } =
        until(&mut b2_re, |f| {
            matches!(f, S::Directory { peers } if peers.iter().any(|p| &p.device_id == b1.id() && p.ipv4.is_some()))
        })
        .await
    else {
        unreachable!()
    };
    assert!(
        b2_restored
            .iter()
            .find(|p| &p.device_id == b1.id())
            .unwrap()
            .ipv4
            .is_some()
    );
    // And roster::directory_for reflects the restored state cleanly.
    let dir_b1 = l
        .app
        .tx({
            let id = b1.id().clone();
            move |ctx| {
                let d = Device::load(ctx.db, &id)?;
                roster::directory_for(ctx.db, &d)
            }
        })
        .await
        .unwrap();
    assert!(dir_b1.iter().any(|p| p.ipv4.is_some()));
}
