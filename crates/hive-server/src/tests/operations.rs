use super::*;
use crate::{db, inbox, lights, rollout};
use hive_proto::{
    grant::{AccessRequest, Grant, GrantOrigin, RequestKind, RequestSyncParams},
    heartbeat::{Heartbeat, NetStatus, RoadMode, RoadStatus},
    policy::Capability,
    release::{ReleaseManifest, RolloutOrder, RolloutStage},
    ui::UiEvent,
};

#[tokio::test]
async fn pending_request_outlives_mail_but_not_its_own_expiry() {
    let (app, a, b) = Lab::offline().await;
    app.tx(move |ctx| {
        let t = now();
        let req = AccessRequest {
            v: 1,
            id: new_nonce(),
            from: b.id().clone(),
            to: a.id().clone(),
            kind: RequestKind::Access {
                scopes: vec![Capability::Exec],
                ttl_secs: 60,
            },
            reason: String::new(),
            issued_at: t,
            expires_at: t + 86400,
        };
        let signed = b.key.sign(&req);
        let letter = b.letter(
            Recipient::Device(a.id().clone()),
            Action::RequestSubmit,
            &signed,
        );
        crate::mailbox::send(ctx, &b.b, 1, letter, None)?;
        assert_eq!(
            ctx.db
                .execute("DELETE FROM mail WHERE expires<?", [t + 3600])?,
            1
        );
        let page = inbox::pending(ctx, a.id(), RequestSyncParams::default(), t + 3600)?;
        assert_eq!(page.len(), 1);
        assert!(page[0].signed == signed && page[0].chain == b.chain);
        assert!(inbox::pending(ctx, b.id(), RequestSyncParams::default(), t + 3600)?.is_empty());
        assert!(inbox::pending(ctx, a.id(), RequestSyncParams::default(), t + 86401)?.is_empty());
        let query = a.letter(
            Recipient::Server,
            Action::RequestSync,
            &RequestSyncParams::default(),
        );
        let opened = crate::mailbox::open(ctx, &a.b, &query)?;
        assert_eq!(
            crate::server_letters::execute(ctx, opened)?
                .result
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert!(crate::mailbox::open(ctx, &a.b, &query).is_err());
        Ok(())
    })
    .await
    .unwrap();
}

async fn query(ws: &mut Socket, path: &str, expected: u16) -> Value {
    send(
        ws,
        D::UiQuery {
            query_ref: 71,
            path: path.into(),
        },
    )
    .await;
    let S::UiAnswer {
        query_ref: 71,
        status,
        body,
    } = until(ws, |f| matches!(f, S::UiAnswer { .. })).await
    else {
        panic!()
    };
    assert_eq!(status, expected, "{path}");
    body
}

#[tokio::test]
async fn desktop_get_routes_and_live_capabilities() {
    let l = Lab::new().await;
    let mut admin = l.connect(&l.a).await;
    let worker = l.a.child("worker", Role::B);
    let mut ws = l.connect(&worker).await;
    for path in [
        "auth/session",
        "auth/login",
        "events",
        "letters",
        "upload",
        "download",
        "unknown",
    ] {
        query(&mut ws, &format!("/ui/v1/{path}?x=1"), 404).await;
    }
    query(&mut ws, "/api/v1/enroll", 404).await;
    let me = query(&mut ws, "/ui/v1/me", 200).await;
    assert_eq!(me["device_id"], "worker");
    assert_eq!(me["via"], "agent");
    assert_eq!(me["role"], json!(Role::B));
    query(&mut ws, "/ui/v1/devices/admin/metrics?range=24h", 200).await;
    query(&mut ws, "/ui/v1/devices/admin/metrics?range=bad", 422).await;
    assert_eq!(
        query(&mut ws, "/ui/v1/activity?limit=1", 200).await["events"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let detail = query(&mut ws, "/ui/v1/devices/admin", 200).await;
    let caps = &detail["device"]["viewer_capabilities"];
    assert!(caps.as_array().unwrap().contains(&json!("view")));
    assert!(caps.as_array().unwrap().contains(&json!("request")));
    assert!(!caps.as_array().unwrap().contains(&json!("exec")));
    send(&mut ws, D::UiSubscribe { on: true }).await;
    until(&mut ws, |f| {
        matches!(
            f,
            S::UiEvent {
                event: UiEvent::Summary { .. }
            }
        )
    })
    .await;
    send(&mut admin, D::Heartbeat { hb: hb(&l.a) }).await;
    let S::UiEvent {
        event: UiEvent::Device { device },
    } = until(&mut ws, |f| {
        matches!(
            f,
            S::UiEvent {
                event: UiEvent::Device { .. }
            }
        )
    })
    .await
    else {
        panic!()
    };
    assert_eq!(json!(device.viewer_capabilities), *caps);
    send(&mut ws, D::UiSubscribe { on: false }).await;
    query(&mut ws, "/ui/v1/summary", 200).await;
    assert!(
        desk(
            &mut admin,
            &l.a,
            Action::MetaSet,
            json!({"device":"admin","name":"new"})
        )
        .await
    );
    let detail = query(&mut ws, "/ui/v1/devices/admin", 200).await;
    assert_eq!(detail["device"]["meta"]["name"], "new");
    assert_eq!(l.app.events.receiver_count(), 0);
}

pub(super) fn hb(agent: &Agent) -> Heartbeat {
    Heartbeat {
        v: 1,
        device_id: agent.id().clone(),
        seq: 1,
        at: now(),
        agent_version: "2".into(),
        update_confirmed: true,
        rollback_order: None,
        platform: Platform::Linux,
        hostname: "host".into(),
        metrics: Default::default(),
        road: RoadStatus {
            mode: RoadMode::Tun,
            et_version: None,
            networks: vec![NetStatus {
                id: if agent.b.role == Role::C {
                    format!("cline:{}", agent.id())
                } else {
                    "main".into()
                },
                running: true,
                ipv4: None,
                peers: vec![],
                nodes: vec![],
                relays: vec![],
                generation: None,
            }],
            open_ports: Default::default(),
            desk_only: false,
        },
        busy: Default::default(),
        clock_skew_secs: None,
    }
}

fn plan(
    a: &Agent,
    update: &DeviceKey,
    stages: Vec<RolloutStage>,
) -> hive_proto::envelope::RolloutStartParams {
    let manifest = update.sign(&ReleaseManifest {
        v: 1,
        version: "2".into(),
        published_at: now(),
        easytier_version: "2.6.4".into(),
        notes: String::new(),
        artifacts: vec![],
        cli: vec![],
    });
    let order = a.key.sign(&RolloutOrder {
        v: 1,
        id: new_nonce(),
        version: "2".into(),
        issuer: a.id().clone(),
        issued_at: now(),
        manifest_sha256: hive_crypto::sha256_hex(&manifest.payload_bytes().unwrap()),
        stages,
    });
    hive_proto::envelope::RolloutStartParams {
        manifest,
        order,
        replace: false,
    }
}

fn canary_plan(
    a: &Agent,
    update: &DeviceKey,
    target: &Agent,
) -> hive_proto::envelope::RolloutStartParams {
    plan(
        a,
        update,
        vec![
            RolloutStage {
                devices: vec![target.id().clone()],
                percent: 0,
                wait_secs: 0,
            },
            RolloutStage {
                devices: vec![],
                percent: 100,
                wait_secs: 0,
            },
        ],
    )
}

#[tokio::test]
async fn the_last_batch_reaches_named_lines_next_to_the_whole_main_network() {
    let (app, a, _, update, _) = Lab::offline_parts().await;
    let b = a.child("worker", Role::B);
    let c = b.child("child", Role::C);
    let stray = b.child("other", Role::C);
    app.tx(move |ctx| {
        for agent in [&a, &b, &c, &stray] {
            let mut d = Device::register(ctx, agent.b.clone(), agent.chain.clone())?;
            if agent.b.role == Role::C {
                d.line = Some("test".into());
            }
            d.save(ctx)?;
        }
        let last = vec![RolloutStage {
            devices: vec![c.id().clone()],
            percent: 100,
            wait_secs: 0,
        }];
        rollout::start(ctx, &a.b, plan(&a, &update, last))?;
        for reached in [&a, &b, &c] {
            assert_eq!(
                Device::load(ctx.db, reached.id())?.update.as_deref(),
                Some("2")
            );
        }
        // A C the order does not name is never guessed by the desk.
        assert!(Device::load(ctx.db, stray.id())?.update.is_none());
        Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_device_that_is_not_here_does_not_hold_up_an_early_batch() {
    let (app, a, _, update, _) = Lab::offline_parts().await;
    // In id order the absent one comes first.
    let gone = a.child("aa-asleep", Role::B);
    let here = a.child("zz-awake", Role::B);
    app.tx(move |ctx| {
        for agent in [&a, &gone, &here] {
            let mut d = Device::register(ctx, agent.b.clone(), agent.chain.clone())?;
            if agent.id() != gone.id() {
                d.seen = Some(crate::now());
            }
            d.save(ctx)?;
        }
        let share = |percent| RolloutStage {
            devices: vec![],
            percent,
            wait_secs: 0,
        };
        rollout::start(ctx, &a.b, plan(&a, &update, vec![share(50), share(100)]))?;
        assert!(Device::load(ctx.db, here.id())?.update.is_some());
        assert!(Device::load(ctx.db, gone.id())?.update.is_none());
        Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn the_owners_devices_wait_for_the_last_batch() {
    let (app, a, _, update, _) = Lab::offline_parts().await;
    let b = a.child("worker", Role::B);
    let x = a.child("laptop", Role::X);
    app.tx(move |ctx| {
        for agent in [&a, &b, &x] {
            Device::register(ctx, agent.b.clone(), agent.chain.clone())?.save(ctx)?;
        }
        let share = |percent| RolloutStage {
            devices: vec![],
            percent,
            wait_secs: 0,
        };
        // A share of the main network before the last batch leaves X out: it only
        // prompts, and others would wait on it (review N-04).
        rollout::start(ctx, &a.b, plan(&a, &update, vec![share(100), share(100)]))?;
        assert_eq!(Device::load(ctx.db, b.id())?.update.as_deref(), Some("2"));
        assert!(Device::load(ctx.db, x.id())?.update.is_none());
        // The last batch reaches it.
        let mut last = plan(&a, &update, vec![share(100)]);
        last.replace = true;
        rollout::start(ctx, &a.b, last)?;
        assert_eq!(Device::load(ctx.db, x.id())?.update.as_deref(), Some("2"));
        Ok(())
    })
    .await
    .unwrap();
}

fn batch(devices: &[&Agent], percent: u8) -> RolloutStage {
    RolloutStage {
        devices: devices.iter().map(|d| d.id().clone()).collect(),
        percent,
        wait_secs: 0,
    }
}

#[tokio::test]
async fn orders_that_would_skip_or_hold_up_the_owners_devices_are_refused() {
    let (app, a, _, update, _) = Lab::offline_parts().await;
    let b = a.child("worker", Role::B);
    let c = b.child("child", Role::C);
    let x = a.child("laptop", Role::X);
    app.tx(move |ctx| {
        for agent in [&a, &b, &c, &x] {
            let mut d = Device::register(ctx, agent.b.clone(), agent.chain.clone())?;
            if agent.b.role == Role::C {
                d.line = Some("test".into());
            }
            d.save(ctx)?;
        }
        // Review M-03. The whole main network first, then only a C: X, left out of the
        // first share, would never be offered the update.
        let skip_x = vec![batch(&[], 100), batch(&[&c], 0)];
        // A share before the last batch, and a last batch that is not all of the rest.
        let partial = vec![batch(&[], 25), batch(&[], 50)];
        // X as the canary: everything after it would wait for its owner.
        let x_first = vec![batch(&[&x], 0), batch(&[], 100)];
        for stages in [skip_x, partial, x_first] {
            assert!(rollout::start(ctx, &a.b, plan(&a, &update, stages)).is_err());
        }
        for id in [a.id(), b.id(), c.id(), x.id()] {
            assert!(Device::load(ctx.db, id)?.update.is_none());
        }
        // Named in the last (here the only) batch, X is reached.
        rollout::start(ctx, &a.b, plan(&a, &update, vec![batch(&[&x], 0)]))?;
        assert_eq!(Device::load(ctx.db, x.id())?.update.as_deref(), Some("2"));
        Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn one_order_walks_to_its_last_batch_and_only_then_reaches_x() {
    // The order A writes (canary, 25 %, everyone and the named C), and one whose middle
    // batch finds no one left: each batch goes out once the earlier ones are healthy, and
    // X is offered the update in the last batch only (review M-03).
    for empty_middle in [false, true] {
        let (app, a, _, update, _) = Lab::offline_parts().await;
        let canary = a.child("canary", Role::B);
        let others: Vec<Agent> = ["first", "second", "third"]
            .into_iter()
            .map(|name| a.child(name, Role::B))
            .collect();
        let c = canary.child("child", Role::C);
        let x = a.child("laptop", Role::X);
        app.tx(move |ctx| {
            let main: Vec<&Agent> = [&a, &canary, &x].into_iter().chain(&others).collect();
            for agent in main.iter().copied().chain([&c]) {
                let mut d = Device::register(ctx, agent.b.clone(), agent.chain.clone())?;
                if agent.b.role == Role::C {
                    d.line = Some("test".into());
                }
                d.save(ctx)?;
            }
            let mut stages = vec![batch(&[&canary], 0)];
            if empty_middle {
                stages.extend([batch(&[], 100), batch(&[], 100)]);
            } else {
                stages.push(batch(&[], 25));
            }
            stages.push(batch(&[&c], 100));
            let batches = stages.len();
            rollout::start(ctx, &a.b, plan(&a, &update, stages))?;
            let mut seen = vec![];
            for _ in 1..batches {
                let mut reached = 0;
                for agent in &main {
                    if Device::load(ctx.db, agent.id())?.update.is_some() {
                        assert_ne!(agent.b.role, Role::X, "X waits for the last batch");
                        reached += 1;
                        // Healthy on the new version: the next batch may go.
                        crate::heartbeat::store(ctx, Device::load(ctx.db, agent.id())?, hb(agent))?;
                    }
                }
                seen.push(reached);
                rollout::tick(ctx, None)?;
            }
            assert_eq!(
                seen,
                if empty_middle {
                    vec![1, 5, 5]
                } else {
                    vec![1, 2]
                }
            );
            for agent in main.iter().copied().chain([&c]) {
                assert_eq!(
                    Device::load(ctx.db, agent.id())?.update.as_deref(),
                    Some("2")
                );
            }
            Ok(())
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn a_line_reported_after_its_batch_is_handed_the_update_again() {
    // The last batch names a C while the desk has no line for it (or its B could not read
    // it then): B gets the hand-over but cannot keep it. Once B reports the line, the
    // desk hands it over again without waiting for a reconnect (review M-04).
    let l = Lab::new().await;
    let b = l.a.child("manager", Role::B);
    let c = b.child("late", Role::C);
    let _admin = l.connect(&l.a).await;
    let mut ws = l.connect(&b).await;
    let order = plan(&l.a, &l.update, vec![batch(&[&b], 0), batch(&[&c], 100)]);
    let (admin, child) = (l.a.b.clone(), c.b.clone());
    let chain = c.chain.clone();
    l.app
        .tx(move |ctx| {
            Device::register(ctx, child, chain)?.save(ctx)?;
            rollout::start(ctx, &admin, order).map(|_| ())
        })
        .await
        .unwrap();
    let to = |who: &Agent| {
        let id = who.id().clone();
        move |f: &S| matches!(f, S::Rollout { targets, .. } if *targets == [id.clone()])
    };
    until(&mut ws, to(&b)).await;
    let mut events = l.app.events.subscribe();
    send(&mut ws, D::Heartbeat { hb: hb(&b) }).await;
    timeout(Duration::from_secs(3), events.recv())
        .await
        .unwrap()
        .unwrap();
    l.app.tx(|ctx| rollout::tick(ctx, None)).await.unwrap();
    until(&mut ws, to(&c)).await;
    // The report comes some time after the hand-over (one right after it is skipped).
    l.app
        .tx(|ctx| rollout::age_hand_overs(ctx, 60))
        .await
        .unwrap();
    let line = hive_proto::ws::CLineReport {
        c: c.id().clone(),
        network_name: "hv-late".into(),
        c_chain: c.chain.clone(),
        c_line_ip: "10.89.1.2".into(),
        b_line_ip: "10.89.1.1".into(),
    };
    send(&mut ws, D::ReportCLines { lines: vec![line] }).await;
    until(&mut ws, to(&c)).await;
}

#[tokio::test]
async fn a_line_report_hands_over_only_the_lines_it_reports() {
    // Review P-07: a reconnect hands every waiting device behind the B over again; a line
    // report only the C devices it names, not the B itself or its other lines.
    let (app, a, _, update, _) = Lab::offline_parts().await;
    let b = a.child("worker", Role::B);
    let first = b.child("first", Role::C);
    let second = b.child("second", Role::C);
    let reported = first.id().clone();
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    app.live.lock().unwrap().insert(b.id().clone(), tx);
    app.tx(move |ctx| {
        for agent in [&a, &b, &first, &second] {
            let mut d = Device::register(ctx, agent.b.clone(), agent.chain.clone())?;
            if agent.b.role == Role::C {
                d.line = Some("test".into());
            }
            d.save(ctx)?;
        }
        let order = plan(&a, &update, vec![batch(&[&b, &first, &second], 0)]);
        rollout::start(ctx, &a.b, order)?;
        // Right after a hand-over (a B reports all its lines as it reconnects) nothing is
        // queued again (review Q-04)...
        rollout::lines_reported(ctx, b.id(), &[first.id().clone()])?;
        // ...later, only what the report names.
        rollout::age_hand_overs(ctx, 60)?;
        rollout::lines_reported(ctx, b.id(), &[first.id().clone()])
    })
    .await
    .unwrap();
    let targets: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok())
        .filter_map(|f| match f {
            S::Rollout { targets, .. } => Some(targets),
            _ => None,
        })
        .collect();
    assert_eq!(targets.len(), 4, "{targets:?}");
    assert_eq!(targets[3], vec![reported]);
}

#[tokio::test]
async fn a_running_rollout_is_replaced_only_on_purpose() {
    use crate::holds::Outcome;
    let (app, a, _, update, _) = Lab::offline_parts().await;
    let first = a.child("first", Role::B);
    let second = a.child("second", Role::B);
    app.tx(move |ctx| {
        for agent in [&a, &first, &second] {
            Device::register(ctx, agent.b.clone(), agent.chain.clone())?.save(ctx)?;
        }
        // The canary gets the update at once; the 100% stage waits for it to be healthy.
        let plan = canary_plan(&a, &update, &first);
        assert!(matches!(rollout::start(ctx, &a.b, plan)?, Outcome::Applied));
        assert_eq!(
            Device::load(ctx.db, first.id())?.update.as_deref(),
            Some("2")
        );

        // A second order while stages remain is refused and changes nothing.
        let plan = canary_plan(&a, &update, &second);
        match rollout::start(ctx, &a.b, plan)? {
            Outcome::Conflict(why) => assert!(why.contains("still in progress"), "{why}"),
            _ => panic!("a running rollout must not be overwritten silently"),
        }
        assert_eq!(
            Device::load(ctx.db, first.id())?.update.as_deref(),
            Some("2")
        );
        assert!(Device::load(ctx.db, second.id())?.update.is_none());

        // Replacing on purpose stops offering the old plan to devices that have not
        // installed it, and starts the new one.
        let mut plan = canary_plan(&a, &update, &second);
        plan.replace = true;
        assert!(matches!(rollout::start(ctx, &a.b, plan)?, Outcome::Applied));
        assert!(Device::load(ctx.db, first.id())?.update.is_none());
        assert_eq!(
            Device::load(ctx.db, second.id())?.update.as_deref(),
            Some("2")
        );
        Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn c_dispatch_and_reconnect_name_only_the_child() {
    let (app, a, _, update, _) = Lab::offline_parts().await;
    let b = a.child("worker", Role::B);
    let c = b.child("child", Role::C);
    let expected = c.id().clone();
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    app.live.lock().unwrap().insert(b.id().clone(), tx);
    app.tx(move |ctx| {
        for agent in [&a, &b, &c] {
            let mut d = Device::register(ctx, agent.b.clone(), agent.chain.clone())?;
            if agent.b.role == Role::C {
                d.line = Some("test".into());
            }
            d.save(ctx)?;
        }
        rollout::start(ctx, &a.b, canary_plan(&a, &update, &c))?;
        rollout::tick(ctx, Some(b.id()))?;
        assert!(Device::load(ctx.db, b.id())?.update.is_none());
        Ok(())
    })
    .await
    .unwrap();
    let deliveries: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok())
        .filter_map(|f| match f {
            S::Rollout { stage, targets, .. } => Some((stage, targets)),
            _ => None,
        })
        .collect();
    assert_eq!(deliveries, vec![(Some(0), vec![expected]); 2]);
}

#[tokio::test]
async fn a_later_version_installed_by_hand_ends_the_planned_update_quietly() {
    let (app, _, worker) = Lab::offline().await;
    let id = worker.id().clone();
    for (now_runs, left, warned) in [("0.1.8", None, 0), ("0.1.5", None, 1)] {
        let id = id.clone();
        let mut beat = hb(&worker);
        beat.agent_version = "0.1.6".into();
        app.tx(move |ctx| {
            let mut d = Device::load(ctx.db, &id)?;
            d.update = Some("0.1.6".into());
            d.hb = Some(beat);
            rollout::report_version(ctx, &mut d, now_runs, None)?;
            assert_eq!(d.update, left, "{now_runs}");
            let n: u32 = ctx
                .db
                .query_row("SELECT count(*) FROM notifications", [], |r| r.get(0))?;
            assert_eq!(n, warned, "{now_runs}");
            Ok(())
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn reconnect_pauses_rollback_before_reoffer() {
    for early in [false, true] {
        let (app, a, _, update, _) = Lab::offline_parts().await;
        let b = a.child("worker", Role::B);
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        app.live.lock().unwrap().insert(b.id().clone(), tx);
        let mut events = app.events.subscribe();
        app.tx(move |ctx| {
            for agent in [&a, &b] {
                Device::register(ctx, agent.b.clone(), agent.chain.clone())?.save(ctx)?;
            }
            let plan = canary_plan(&a, &update, &b);
            let id = plan.order.decode_unverified()?.id;
            rollout::start(ctx, &a.b, plan)?;
            if !early {
                crate::heartbeat::store(ctx, Device::load(ctx.db, b.id())?, hb(&b))?;
            }
            let mut d = Device::load(ctx.db, b.id())?;
            rollout::report_version(ctx, &mut d, "1", early.then_some(&id))?;
            d.save(ctx)?;
            rollout::tick(ctx, Some(b.id()))?;
            let mut beat = hb(&b);
            beat.agent_version = "1".into();
            beat.rollback_order = Some(id);
            crate::heartbeat::store(ctx, d, beat)?;
            rollout::tick(ctx, None)?;
            assert!(Device::load(ctx.db, b.id())?.update.is_none());
            assert!(Device::load(ctx.db, a.id())?.update.is_none());
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(
            std::iter::from_fn(|| rx.try_recv().ok())
                .filter(|f| matches!(f, S::Rollout { .. }))
                .count(),
            1
        );
        assert_eq!(std::iter::from_fn(|| events.try_recv().ok()).filter(|e| matches!(e, UiEvent::Activity {event} if event.kind == hive_proto::audit::AuditKind::Rollback)).count(), 1);
    }
}

#[tokio::test]
async fn broken_or_unconfirmed_canary_blocks_promotion() {
    use hive_proto::device::Light;
    let (app, a, _, update, _) = Lab::offline_parts().await;
    let b = a.child("worker", Role::B);
    app.tx(move |ctx| {
        for agent in [&a, &b] {
            Device::register(ctx, agent.b.clone(), agent.chain.clone())?.save(ctx)?;
        }
        rollout::start(ctx, &a.b, canary_plan(&a, &update, &b))?;
        for case in 0..6 {
            let mut h = hb(&b);
            let light = match case {
                0 => {
                    h.road.networks.clear();
                    Light::Yellow
                }
                1 => {
                    h.road.networks[0].running = false;
                    Light::Yellow
                }
                2 => {
                    h.road.networks[0].id = "other".into();
                    Light::Yellow
                }
                3 => {
                    h.road.mode = RoadMode::Stopped;
                    Light::Gray
                }
                4 => {
                    h.update_confirmed = false;
                    Light::Green
                }
                _ => Light::Green,
            };
            crate::heartbeat::store(ctx, Device::load(ctx.db, b.id())?, h)?;
            assert_eq!(lights::view(&Device::load(ctx.db, b.id())?, 0).light, light);
            rollout::tick(ctx, None)?;
            assert_eq!(Device::load(ctx.db, a.id())?.update.is_some(), case == 5);
        }
        Ok(())
    })
    .await
    .unwrap();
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
    let mut owner = l.connect(&x).await;
    for socket in [&mut admin, &mut ws] {
        send(socket, D::UiSubscribe { on: true }).await;
        until(socket, |f| {
            matches!(
                f,
                S::UiEvent {
                    event: UiEvent::Summary { .. }
                }
            )
        })
        .await;
    }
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
    until(
        &mut admin,
        |f| matches!(f, S::UiEvent {event: UiEvent::Inbox {item}} if item.id == request.id),
    )
    .await;
    until(&mut ws, |f| {
        assert!(!matches!(
            f,
            S::UiEvent {
                event: UiEvent::Inbox { .. }
            }
        ));
        matches!(
            f,
            S::UiEvent {
                event: UiEvent::Activity { .. }
            }
        )
    })
    .await;
    assert_eq!(query(&mut ws, "/ui/v1/inbox", 200).await, json!([]));
    assert_eq!(
        query(&mut ws, "/ui/v1/summary", 200).await["pending_inbox"],
        0
    );
    assert_eq!(
        query(&mut owner, "/ui/v1/inbox", 200).await[0]["id"],
        json!(request.id)
    );
    assert_eq!(
        query(&mut admin, "/ui/v1/summary", 200).await["pending_inbox"],
        1
    );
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
        cli: vec![],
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

#[tokio::test]
async fn holds_list_is_x_only_pending_only_and_covers_both_kinds() {
    use hive_proto::{
        net::RoadAdmission,
        revocation::{Revocation, RevocationNotice},
        ui::{HeldItem, HeldKind},
    };
    let l = Lab::new().await;
    let x = l.a.child("owner", Role::X);
    let b = l.a.child("worker", Role::B);
    let mut admin = l.connect(&l.a).await;
    let mut owner = l.connect(&x).await;
    let mut worker = l.connect(&b).await;

    assert_eq!(query(&mut owner, "/ui/v1/holds", 200).await, json!([]));
    query(&mut admin, "/ui/v1/holds", 403).await;
    query(&mut worker, "/ui/v1/holds", 403).await;

    // Fill A's hourly revocation limit, then trigger one held revocation with a reason.
    for i in 0..3 {
        let t = l.a.child(&format!("rev-{i}"), Role::B);
        let _ws = l.connect(&t).await;
        send(&mut admin, l.a.notice(&t)).await;
        until(
            &mut owner,
            |f| matches!(f, S::Revocations { revocations, .. } if revocations.len() == i + 1),
        )
        .await;
    }
    let held_target = l.a.child("rev-held", Role::B);
    let _ws = l.connect(&held_target).await;
    let notice = RevocationNotice {
        revocation: l.a.key.sign(&Revocation {
            v: 1,
            id: new_nonce(),
            target_device: held_target.id().clone(),
            target_pubkey: held_target.key.public(),
            target_role: held_target.b.role,
            target_manager: None,
            reason: "device retired".into(),
            issuer: Issuer::Device(l.a.id().clone()),
            issued_at: now(),
        }),
        issuer_chain: l.a.chain.clone(),
    };
    send(&mut admin, D::PublishRevocation { notice }).await;
    until(
        &mut owner,
        |f| matches!(f, S::Notify { notification } if notification.kind == "held"),
    )
    .await;

    // Fill the hourly rekey limit, then trigger two held rekeys (one switching admission, one plain).
    for _ in 0..3 {
        assert!(desk(&mut admin, &l.a, Action::RoadRekey, json!({})).await);
    }
    let r2 = desk_reply(
        &mut admin,
        &l.a,
        Action::RoadRekey,
        json!({"admission": "shared"}),
    )
    .await;
    assert!(r2.ok && r2.result["held_id"] == 2);
    let r3 = desk_reply(&mut admin, &l.a, Action::RoadRekey, json!({})).await;
    assert!(r3.ok && r3.result["held_id"] == 3);

    // Simulate a legacy pre-migration row with NULL `at`.
    l.app
        .tx(|ctx| {
            ctx.db.execute("UPDATE holds SET at=NULL WHERE id=3", [])?;
            Ok(())
        })
        .await
        .unwrap();

    // A and B are still forbidden; X sees all three pending holds oldest first.
    query(&mut admin, "/ui/v1/holds", 403).await;
    query(&mut worker, "/ui/v1/holds", 403).await;
    let raw = query(&mut owner, "/ui/v1/holds", 200).await;
    let text = raw.to_string();
    for forbidden in ["issuer_chain", "\"sig\"", "signature"] {
        assert!(!text.contains(forbidden), "leaked {forbidden} in {text}");
    }
    let items: Vec<HeldItem> = serde_json::from_value(raw).unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(items[0].id, 1);
    assert_eq!(items[0].kind, HeldKind::Revocation);
    assert_eq!(items[0].requested_by.as_ref(), Some(l.a.id()));
    assert_eq!(items[0].target.as_ref(), Some(held_target.id()));
    assert_eq!(items[0].reason.as_deref(), Some("device retired"));
    assert_eq!(items[0].admission, None);
    assert!(items[0].held_at.is_some());

    assert_eq!(items[1].id, 2);
    assert_eq!(items[1].kind, HeldKind::Rekey);
    assert_eq!(items[1].requested_by.as_ref(), Some(l.a.id()));
    assert_eq!(items[1].target, None);
    assert_eq!(items[1].reason, None);
    assert_eq!(items[1].admission, Some(RoadAdmission::Shared));
    assert!(items[1].held_at.is_some());

    assert_eq!(items[2].id, 3);
    assert_eq!(items[2].kind, HeldKind::Rekey);
    assert_eq!(items[2].admission, None);
    assert_eq!(items[2].held_at, None);

    // Release revocation #1: target becomes revoked and disappears from pending holds.
    assert!(
        desk(
            &mut owner,
            &x,
            Action::HeldRelease,
            json!({"held_id": 1, "release": true})
        )
        .await
    );
    assert!(l.device(held_target.id()).await.revoked);

    // Drop rekey #2: admission stays credential and #2 disappears from pending holds.
    assert!(
        desk(
            &mut owner,
            &x,
            Action::HeldRelease,
            json!({"held_id": 2, "release": false})
        )
        .await
    );
    let left: Vec<HeldItem> =
        serde_json::from_value(query(&mut owner, "/ui/v1/holds", 200).await).unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].id, 3);

    // Release rekey #3: generation advances and pending list becomes empty.
    assert!(
        desk(
            &mut owner,
            &x,
            Action::HeldRelease,
            json!({"held_id": 3, "release": true})
        )
        .await
    );
    assert_eq!(query(&mut owner, "/ui/v1/holds", 200).await, json!([]));
    l.app
        .tx(|ctx| {
            assert_eq!(crate::road::admission(ctx.db)?, RoadAdmission::Credential);
            assert_eq!(crate::road::generation(ctx.db)?, 4);
            Ok(())
        })
        .await
        .unwrap();

    // Dropping a held revocation leaves the target active and clears it from /holds.
    let drop_target = l.a.child("rev-drop", Role::B);
    let _ws = l.connect(&drop_target).await;
    send(&mut admin, l.a.notice(&drop_target)).await;
    until(
        &mut owner,
        |f| matches!(f, S::Notify { notification } if notification.kind == "held"),
    )
    .await;
    let items: Vec<HeldItem> =
        serde_json::from_value(query(&mut owner, "/ui/v1/holds", 200).await).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].target.as_ref(), Some(drop_target.id()));
    assert!(
        desk(
            &mut owner,
            &x,
            Action::HeldRelease,
            json!({"held_id": items[0].id, "release": false})
        )
        .await
    );
    assert!(!l.device(drop_target.id()).await.revoked);
    assert_eq!(query(&mut owner, "/ui/v1/holds", 200).await, json!([]));
}

#[tokio::test]
async fn device_views_carry_the_badge_key_so_a_can_revoke_a_c() {
    let (app, a, _, _, _) = Lab::offline_parts().await;
    let b = a.child("worker", Role::B);
    let c = b.child("child", Role::C);
    app.tx(move |ctx| {
        for agent in [&a, &b, &c] {
            Device::register(ctx, agent.b.clone(), agent.chain.clone())?.save(ctx)?;
        }
        let d = Device::load(ctx.db, c.id())?;
        assert_eq!(crate::lights::view(&d, 0).pubkey, Some(c.key.public()));
        Ok(())
    })
    .await
    .unwrap();
}
