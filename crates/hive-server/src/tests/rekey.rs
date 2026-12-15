use super::*;
use crate::{db, fallback, heartbeat, lights, rekey, revocation, road, ui_api};
use hive_proto::{
    device::{DeviceStatus, Light},
    envelope::{ErrorCode, FallbackMode},
    heartbeat::RoadMode,
    limits::{REKEY_DONE_AFTER_SECS, REKEY_SETTLE_SECS, SHARED_REKEY_EVERY_SECS},
    net::{RekeyReason, RekeyState, RelayData, RoadAdmission, RoadAuth, RoadOverview},
    revocation::{Revocation, RevocationNotice},
};
use std::sync::atomic::Ordering;
use tokio::sync::Notify;

async fn prepare(app: &App, mode: RoadAdmission) {
    app.tx(move |ctx| rekey::prepare(ctx, mode, RekeyReason::Manual, None))
        .await
        .unwrap();
}

async fn overview(app: &App) -> RoadOverview {
    app.tx(|ctx| rekey::overview(ctx.db, &Device::all(ctx.db)?))
        .await
        .unwrap()
}

async fn beat(app: &App, agent: &Agent, generation: Option<u64>) {
    let mut hb = operations::hb(agent);
    hb.road.networks[0].generation = generation;
    app.tx(move |ctx| heartbeat::store(ctx, Device::load(ctx.db, &hb.device_id)?, hb))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_device_without_a_road_has_no_address_and_holds_up_no_rekey() {
    let l = Lab::new().await;
    let b = l.a.child("worker", Role::B);
    let sandbox = l.a.child("sandbox", Role::B);
    let mut admin = l.connect(&l.a).await;
    let _b = l.connect(&b).await;
    let _s = l.connect(&sandbox).await;
    let listed = |f: &S, id: &DeviceId| match f {
        S::Directory { peers } => peers
            .iter()
            .find(|p| &p.device_id == id)
            .map(|p| p.ipv4.is_some()),
        _ => None,
    };
    let road = async |mode: RoadMode, desk_only: bool| {
        let mut hb = operations::hb(&sandbox);
        hb.road.mode = mode;
        hb.road.desk_only = desk_only;
        if mode == RoadMode::Stopped {
            hb.road.networks.clear();
        }
        l.app
            .tx(move |ctx| heartbeat::store(ctx, Device::load(ctx.db, &hb.device_id)?, hb))
            .await
            .unwrap();
        let d = l.device(sandbox.id()).await;
        lights::view(&d, 0)
    };
    let id = sandbox.id();
    until(&mut admin, |f| listed(f, id) == Some(true)).await;

    // Stopped by the user: gray, and the others stop trying its address at once.
    let v = road(RoadMode::Stopped, false).await;
    assert_eq!(
        (v.status, v.light),
        (DeviceStatus::Disconnected, Light::Gray)
    );
    until(&mut admin, |f| listed(f, id) == Some(false)).await;
    road(RoadMode::Tun, false).await;
    until(&mut admin, |f| listed(f, id) == Some(true)).await;

    // Never uses the road: a healthy device that goes through the desk.
    let v = road(RoadMode::Stopped, true).await;
    assert_eq!((v.status, v.light), (DeviceStatus::Active, Light::Green));
    assert!(v.desk_only && v.ipv4.is_none() && v.road_join.is_none());
    until(&mut admin, |f| listed(f, id) == Some(false)).await;

    // A rekey waits for the other two devices only.
    prepare(&l.app, RoadAdmission::Credential).await;
    assert_eq!(overview(&l.app).await.rekey.unwrap().total, 2);
}

async fn age(app: &App, seconds: i64) {
    app.tx(move |ctx| {
        ctx.db.execute("UPDATE records SET doc=json_set(doc,'$.started_at',?) WHERE bucket='system' AND id='rekey'", [now() - seconds])?;
        Ok(())
    }).await.unwrap();
}

#[tokio::test]
async fn shared_hello_before_the_worker_updates_both_vps_nodes_first() {
    let l = Lab::new().await;
    let s = l.a.child("vps", Role::S);
    let b = l.a.child("worker", Role::B);
    let mut vps = l.connect(&s).await;
    let _worker = l.connect(&b).await;
    let actor = l.a.id().clone();
    l.app
        .tx(move |ctx| fallback::tick(ctx, Some((&actor, FallbackMode::ForceOn))))
        .await
        .unwrap();
    prepare(&l.app, RoadAdmission::Shared).await;
    let mut reconnect = l.hello(&b, true).await;
    let S::Welcome { assignments, .. } = recv(&mut reconnect).await else {
        panic!()
    };
    assert!(assignments[0].generation == 1 && !assignments[0].secure_mode);
    assert!(matches!(assignments[0].auth, RoadAuth::Secret { .. }));
    until(&mut vps, |f| matches!(f, S::Assignments { assignments }
        if assignments.len() == 2 && assignments.iter().all(|a| !a.secure_mode && a.generation == 1))).await;
    assert_eq!(*l.road.1.issued.lock().unwrap(), [0]);
}

#[tokio::test]
async fn offline_across_both_switches_gets_only_a_fresh_card_and_public_views_are_safe() {
    let l = Lab::new().await;
    let s = l.a.child("vps", Role::S);
    let b = l.a.child("worker", Role::B);
    let mut admin = l.connect(&l.a).await;
    let _vps = l.connect(&s).await;
    let mut worker = l.connect(&b).await;
    beat(&l.app, &s, Some(0)).await;
    beat(&l.app, &l.a, Some(0)).await;
    beat(&l.app, &b, None).await;
    worker.close(None).await.unwrap();
    timeout(Duration::from_secs(3), async {
        while l.app.live.lock().unwrap().contains_key(b.id()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let old = l.device(b.id()).await;
    let old_id = old.credential.unwrap();
    let old_assignment = old.assignment.unwrap();
    let original = l.device(s.id()).await.assignment.unwrap();
    assert!(
        desk(
            &mut admin,
            &l.a,
            Action::RoadRekey,
            json!({"admission":"shared"})
        )
        .await
    );
    l.app
        .tx(move |ctx| {
            let due: i64 = ctx.db.query_row(
                "SELECT deadline FROM retire WHERE credential=?",
                [old_id],
                |r| r.get(0),
            )?;
            assert!(due <= now());
            Ok(())
        })
        .await
        .unwrap();
    rekey::advance(&l.app).await.unwrap();
    let shared = l.device(b.id()).await;
    assert!(shared.credential.is_none() && shared.expires == 0);
    assert!(
        lights::view(&shared, 1)
            .road_join
            .unwrap()
            .card_expires
            .is_none()
    );
    let shared = shared.assignment.unwrap();
    assert!(!shared.secure_mode && shared.generation == 1);
    assert!(shared.network_name != original.network_name && shared.auth != original.auth);
    assert_eq!(*l.road.1.issued.lock().unwrap(), [0]);
    l.app.retire().await.unwrap();
    assert!(l.road.0.lock().unwrap().is_empty());
    assert!(
        desk(
            &mut admin,
            &l.a,
            Action::RoadRekey,
            json!({"admission":"credential"})
        )
        .await
    );
    rekey::advance(&l.app).await.unwrap();
    assert!(l.device(b.id()).await.credential.is_none());
    assert_eq!(*l.road.1.issued.lock().unwrap(), [0]);
    l.road.1.generation.store(2, Ordering::SeqCst);
    beat(&l.app, &s, Some(2)).await;
    rekey::advance(&l.app).await.unwrap();
    let current = l.device(b.id()).await;
    assert!(
        l.road
            .0
            .lock()
            .unwrap()
            .contains_key(current.credential.as_ref().unwrap())
    );
    let mut worker = l.hello(&b, true).await;
    let S::Welcome { assignments, .. } = recv(&mut worker).await else {
        panic!()
    };
    assert_eq!(assignments, current.assignments());
    assert!(assignments[0].auth != old_assignment.auth && assignments[0].generation == 2);
    assert_eq!(*l.road.1.issued.lock().unwrap(), [0, 2]);
    beat(&l.app, &b, Some(2)).await;
    l.app
        .tx(move |ctx| {
            let reader = ui_api::Reader::Device("admin".parse().unwrap());
            let viewer = reader.viewer(ctx)?;
            let summary = ui_api::overview(ctx, &viewer)?;
            assert_eq!(summary.road.rekey.as_ref().unwrap().moved, 2);
            let views = Device::all(ctx.db)?
                .iter()
                .map(|d| lights::for_viewer(ctx.db, d, &viewer))
                .collect::<anyhow::Result<Vec<_>>>()?;
            let audit = crate::audit::page(ctx.db, Default::default())?;
            let public = db::json(&(summary, views, audit))?;
            let last = Device::load(ctx.db, s.id())?.assignment.unwrap();
            assert!(last.network_name != shared.network_name && last.auth != shared.auth);
            for a in [
                original,
                shared,
                last,
                old_assignment,
                assignments[0].clone(),
            ] {
                let secret = match a.auth {
                    RoadAuth::Secret { network_secret } => network_secret,
                    RoadAuth::Credential { credential } => credential,
                };
                assert!(!public.contains(&a.network_name) && !public.contains(&secret));
            }
            Ok(())
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn rekey_letters_share_one_limit_and_only_x_can_release_or_drop() {
    let l = Lab::new().await;
    let x = l.a.child("owner", Role::X);
    let b = l.a.child("worker", Role::B);
    let mut admin = l.connect(&l.a).await;
    let mut owner = l.connect(&x).await;
    let mut worker = l.connect(&b).await;
    assert!(!desk(&mut worker, &b, Action::RoadRekey, json!({})).await);
    assert!(desk(&mut admin, &l.a, Action::RoadRekey, json!({})).await);
    assert!(
        desk(
            &mut owner,
            &x,
            Action::RoadRekey,
            json!({"admission":"credential"})
        )
        .await
    );
    assert!(desk(&mut admin, &l.a, Action::RoadRekey, json!({})).await);
    let progress = overview(&l.app).await.rekey.unwrap();
    assert_eq!(
        (progress.generation, progress.reason),
        (3, RekeyReason::Manual)
    );
    let switch = json!({"admission":"shared"});
    let held = desk_reply(&mut admin, &l.a, Action::RoadRekey, switch.clone()).await;
    assert!(held.ok && held.result["held_id"] == 1);
    assert_eq!(overview(&l.app).await.generation, 3);
    let release = json!({"held_id":1,"release":true});
    assert!(!desk(&mut admin, &l.a, Action::HeldRelease, release.clone()).await);
    beat(&l.app, &b, None).await;
    for (action, params) in [
        (Action::RoadRekey, switch),
        (Action::HeldRelease, release.clone()),
    ] {
        let r = desk_reply(&mut owner, &x, action, params).await;
        let e = r.error.unwrap();
        assert!(!r.ok && e.code == ErrorCode::Conflict && e.message.contains("worker"));
        assert_eq!(overview(&l.app).await.generation, 3);
    }
    beat(&l.app, &b, Some(0)).await;
    assert!(desk(&mut owner, &x, Action::HeldRelease, release.clone()).await);
    assert!(!desk(&mut owner, &x, Action::HeldRelease, release).await);
    let progress = overview(&l.app).await.rekey.unwrap();
    assert_eq!(progress.generation, 4);
    assert_eq!(progress.reason, RekeyReason::AdmissionChange);
    assert_eq!(progress.admission, RoadAdmission::Shared);
    let held = desk_reply(&mut owner, &x, Action::RoadRekey, json!({})).await;
    assert_eq!(held.result["held_id"], 2);
    for release in [false, true] {
        let result = desk(
            &mut owner,
            &x,
            Action::HeldRelease,
            json!({"held_id":2,"release":release}),
        )
        .await;
        assert_eq!(result, !release);
    }
    assert_eq!(overview(&l.app).await.generation, 4);
}

#[tokio::test]
async fn revocation_rotates_only_for_secret_holders_and_never_delivers_to_them() {
    for mode in [RoadAdmission::Credential, RoadAdmission::Shared] {
        for role in [Role::S, Role::B, Role::D, Role::X, Role::C] {
            let (app, a, _, _, _) = Lab::offline_parts().await;
            let b = a.child("worker", Role::B);
            let issuer = if role == Role::C { &b } else { &a };
            let target = issuer.child("target", role);
            let D::PublishRevocation { notice } = issuer.notice(&target) else {
                unreachable!()
            };
            let id = target.id().clone();
            app.tx(move |ctx| {
                for agent in [a, target] {
                    Device::register(ctx, agent.b, agent.chain)?.save(ctx)?;
                }
                db::put(ctx.db, "system", "admission", &mode)
            })
            .await
            .unwrap();
            if role != Role::C {
                app.renew(id.clone()).await.unwrap();
            }
            app.tx(move |ctx| revocation::publish(ctx, notice, false))
                .await
                .unwrap();
            rekey::advance(&app).await.unwrap();
            let rotates = role == Role::S || (mode == RoadAdmission::Shared && role != Role::C);
            let o = overview(&app).await;
            assert_eq!(o.generation, u64::from(rotates), "{mode:?} {role:?}");
            if rotates {
                let p = o.rekey.unwrap();
                assert_eq!(p.reason, RekeyReason::Revocation);
                assert_eq!(p.total, 1);
                assert_eq!(
                    p.state == RekeyState::WaitingForVps,
                    mode == RoadAdmission::Credential
                );
            }
            app.tx(move |ctx| {
                let d = Device::load(ctx.db, &id)?;
                assert!(d.revoked && !d.assigned(1));
                Ok(())
            })
            .await
            .unwrap();
        }
    }
}

#[tokio::test]
async fn revoking_a_cascades_once_and_waits_for_a_replacement_vps() {
    let (app, a, root, _, admin) = Lab::offline_parts().await;
    let vps = a.child("vps", Role::S);
    let notice = RevocationNotice {
        revocation: root.sign(&Revocation {
            v: 1,
            id: new_nonce(),
            target_device: a.id().clone(),
            target_pubkey: a.key.public(),
            target_role: Role::A,
            target_manager: None,
            reason: String::new(),
            issuer: Issuer::Root,
            issued_at: now(),
        }),
        issuer_chain: BadgeChain(vec![]),
    };
    app.tx(move |ctx| {
        for agent in [a, vps] {
            let mut d = Device::register(ctx, agent.b, agent.chain)?;
            d.assign(ctx, None)?;
            d.save(ctx)?;
        }
        revocation::publish(ctx, notice, false)?;
        assert!(Device::all(ctx.db)?.iter().all(|d| d.revoked));
        assert_eq!(road::generation(ctx.db)?, 1);
        Ok(())
    })
    .await
    .unwrap();
    rekey::advance(&app).await.unwrap();
    let p = overview(&app).await.rekey.unwrap();
    assert_eq!((p.total, p.state), (0, RekeyState::WaitingForVps));
    assert!(admin.0.lock().unwrap().is_empty());
    let replacement = Agent::admin(&root).child("replacement", Role::S);
    let replacement = app
        .tx(move |ctx| {
            Device::register(ctx, replacement.b.clone(), replacement.chain.clone())?.save(ctx)?;
            Ok(replacement)
        })
        .await
        .unwrap();
    rekey::advance(&app).await.unwrap();
    beat(&app, &replacement, Some(1)).await;
    rekey::advance(&app).await.unwrap();
    assert!(overview(&app).await.rekey.is_none());
}

#[tokio::test]
async fn only_vps_main_heartbeat_unlocks_cards_and_welcome_counts_toward_progress() {
    let l = Lab::new().await;
    let s = l.a.child("vps", Role::S);
    let b = l.a.child("worker", Role::B);
    let x = l.a.child("owner", Role::X);
    let mut vps = l.connect(&s).await;
    let mut worker = l.connect(&b).await;
    let owner = l.connect(&x).await;
    let original = l.device(x.id()).await;
    prepare(&l.app, RoadAdmission::Credential).await;
    rekey::advance(&l.app).await.unwrap();
    until(
        &mut vps,
        |f| matches!(f, S::Assignments { assignments } if assignments[0].generation == 1),
    )
    .await;
    beat(&l.app, &s, Some(0)).await;
    let mut wrong = operations::hb(&s);
    wrong.road.networks[0].id = "relay".into();
    wrong.road.networks[0].generation = Some(1);
    l.app
        .tx(move |ctx| heartbeat::store(ctx, Device::load(ctx.db, &wrong.device_id)?, wrong))
        .await
        .unwrap();
    age(&l.app, REKEY_DONE_AFTER_SECS + 1).await;
    rekey::advance(&l.app).await.unwrap();
    assert_eq!(
        overview(&l.app).await.rekey.unwrap().state,
        RekeyState::WaitingForVps
    );
    drop(owner);
    let mut reconnect = l.hello(&x, true).await;
    assert!(
        matches!(recv(&mut reconnect).await, S::Welcome{assignments,..} if assignments == original.assignments())
    );
    drop(reconnect);
    assert_eq!(l.device(b.id()).await.revision, 1);
    assert_eq!(*l.road.1.issued.lock().unwrap(), [0, 0]);
    age(&l.app, 0).await;
    l.road.1.generation.store(1, Ordering::SeqCst);
    beat(&l.app, &s, Some(1)).await;
    rekey::advance(&l.app).await.unwrap();
    until(
        &mut worker,
        |f| matches!(f, S::Assignments { assignments } if assignments[0].generation == 1),
    )
    .await;
    assert_eq!(*l.road.1.issued.lock().unwrap(), [0, 0, 1, 1]);
    let progress = overview(&l.app).await.rekey.unwrap();
    assert_eq!(
        (progress.state, progress.moved, progress.total),
        (RekeyState::Moving, 1, 3)
    );
    beat(&l.app, &b, Some(1)).await;
    let mut owner = l.hello(&x, true).await;
    assert!(
        matches!(recv(&mut owner).await, S::Welcome{assignments,..} if assignments[0].generation == 1)
    );
    assert_eq!(overview(&l.app).await.rekey.unwrap().moved, 2);
    beat(&l.app, &x, Some(1)).await;
    rekey::advance(&l.app).await.unwrap();
    assert!(overview(&l.app).await.rekey.is_none());
    let d = l.device(x.id()).await;
    let join = lights::view(&d, 1).road_join.unwrap();
    assert!(join.current && join.card_expires == Some(d.expires));
    assert!(!lights::view(&d, 2).road_join.unwrap().current);
}

async fn restart(mut app: App, road: Arc<MockRoadAdmin>) -> App {
    let dir = Arc::get_mut(&mut app).unwrap().test_dir.take().unwrap();
    drop(app);
    let config = Config::load(&dir.path().join("hive-server.toml")).unwrap();
    let mut app = AppState::new(config, road).await.unwrap();
    Arc::get_mut(&mut app).unwrap().test_dir = Some(dir);
    app
}

#[tokio::test]
async fn restart_resumes_prepared_and_sready_without_reissuing() {
    let (app, a, _, _, admin) = Lab::offline_parts().await;
    let vps = a.child("vps", Role::S);
    let worker = a.child("worker", Role::B);
    let (vps, worker) = app
        .tx(move |ctx| {
            for d in [&vps, &worker] {
                Device::register(ctx, d.b.clone(), d.chain.clone())?.save(ctx)?;
            }
            Ok((vps, worker))
        })
        .await
        .unwrap();
    prepare(&app, RoadAdmission::Credential).await;
    let app = restart(app, admin.clone()).await;
    rekey::advance(&app).await.unwrap();
    assert!(admin.0.lock().unwrap().is_empty());
    admin.1.generation.store(1, Ordering::SeqCst);
    beat(&app, &vps, Some(1)).await;
    let app = restart(app, admin.clone()).await;
    rekey::advance(&app).await.unwrap();
    rekey::advance(&app).await.unwrap();
    assert_eq!(*admin.1.issued.lock().unwrap(), [1]);
    app.tx(move |ctx| {
        assert!(Device::load(ctx.db, worker.id())?.assigned(1));
        Ok(())
    })
    .await
    .unwrap();
    age(&app, REKEY_DONE_AFTER_SECS).await;
    rekey::advance(&app).await.unwrap();
    assert!(overview(&app).await.rekey.is_none());
}

#[tokio::test]
async fn racing_rekey_commits_immediate_retirement_not_the_new_card() {
    let (app, a, _, _, road) = Lab::offline_parts().await;
    let worker = a.child("worker", Role::B);
    let id = worker.id().clone();
    app.tx(move |ctx| Device::register(ctx, worker.b, worker.chain)?.save(ctx))
        .await
        .unwrap();
    let resume = Arc::new(Notify::new());
    *road.1.pause.lock().unwrap() = Some(resume.clone());
    let other = app.clone();
    let job = tokio::spawn(async move { other.renew(id).await });
    timeout(Duration::from_secs(5), road.1.started.notified())
        .await
        .unwrap();
    prepare(&app, RoadAdmission::Shared).await;
    resume.notify_one();
    assert!(job.await.unwrap().is_err());
    assert_eq!(road.0.lock().unwrap().len(), 1);
    app.retire().await.unwrap();
    assert!(road.0.lock().unwrap().is_empty());
    rekey::advance(&app).await.unwrap();
    assert_eq!(
        overview(&app).await.rekey.unwrap().state,
        RekeyState::Moving
    );
    assert_eq!(*road.1.issued.lock().unwrap(), [0]);
}

#[tokio::test]
async fn shared_rotation_and_expiry_are_once_only_and_fallback_waits() {
    let l = Lab::new().await;
    let b = l.a.child("worker", Role::B);
    let _worker = l.connect(&b).await;
    let _admin = l.connect(&l.a).await;
    prepare(&l.app, RoadAdmission::Shared).await;
    rekey::advance(&l.app).await.unwrap();
    assert!(l.device(b.id()).await.assigned(1));
    beat(&l.app, &b, Some(1)).await;
    beat(&l.app, &l.a, Some(1)).await;
    rekey::advance(&l.app).await.unwrap();
    l.app
        .tx(move |ctx| {
            assert!(rekey::settling(ctx.db, now())?);
            let obs = fallback::observe(ctx, now())?;
            assert!(obs.unreachable.is_empty() && !obs.holds_without_relay);
            fallback::tick(ctx, Some((b.id(), FallbackMode::ForceOn)))?;
            assert!(fallback::load(ctx.db)?.state.enabled);
            fallback::tick(ctx, Some((b.id(), FallbackMode::ForceOff)))?;
            assert!(!fallback::load(ctx.db)?.state.enabled);
            Ok(())
        })
        .await
        .unwrap();
    age(&l.app, REKEY_SETTLE_SECS).await;
    l.app
        .tx(|ctx| {
            assert_eq!(fallback::observe(ctx, now())?.unreachable.len(), 1);
            Ok(())
        })
        .await
        .unwrap();
    age(&l.app, SHARED_REKEY_EVERY_SECS).await;
    rekey::advance(&l.app).await.unwrap();
    assert_eq!(
        overview(&l.app).await.rekey.unwrap().reason,
        RekeyReason::Scheduled
    );
    l.app
        .tx(|ctx| {
            let mut d = Device::load(ctx.db, &"worker".parse().unwrap())?;
            d.badge.valid_until = now() - 1;
            d.save(ctx)
        })
        .await
        .unwrap();
    rekey::advance(&l.app).await.unwrap();
    rekey::advance(&l.app).await.unwrap();
    let p = overview(&l.app).await.rekey.unwrap();
    assert_eq!(
        (p.reason, p.generation, p.total),
        (RekeyReason::BadgeExpired, 3, 1)
    );
    assert!(l.device(&"worker".parse().unwrap()).await.assigned(2));
}

#[tokio::test]
async fn admission_selects_auth_and_public_peers_for_both_vps_nodes_and_members() {
    for shared in [false, true] {
        let (mut app, a, _, _, admin) = Lab::offline_parts().await;
        Arc::get_mut(&mut app).unwrap().config.road = toml::from_str(
            r#"peers = [{uri="tcp://plain:1"}, {uri="tcp://both:2",secure=true,public_key="pin"}]"#,
        )
        .unwrap();
        let ids = app
            .tx(move |ctx| {
                assert_eq!(road::admission(ctx.db)?, RoadAdmission::Credential);
                assert_eq!(road::generation(ctx.db)?, 0);
                if shared {
                    db::put(ctx.db, "system", "admission", &RoadAdmission::Shared)?;
                }
                db::put(ctx.db, "system", "generation", &42)?;
                fallback::tick(ctx, Some((a.id(), FallbackMode::ForceOn)))?;
                let mut ids = vec![];
                for agent in [
                    a.child("vps", Role::S),
                    a.child("store", Role::D),
                    a.child("worker", Role::B),
                    a.child("owner", Role::X),
                    a,
                ] {
                    ids.push(agent.id().clone());
                    Device::register(ctx, agent.b, agent.chain)?.save(ctx)?;
                }
                Ok(ids)
            })
            .await
            .unwrap();
        for id in ids {
            app.renew(id).await.unwrap();
        }
        assert_eq!(admin.0.lock().unwrap().len(), if shared { 0 } else { 3 });
        app.tx(move |ctx| {
            let mut members = None;
            for mut d in Device::all(ctx.db)? {
                let vps = d.badge.role == Role::S;
                let manager = vps || d.badge.role == Role::A;
                let card = !shared && !manager;
                assert_eq!(d.credential.is_some(), card);
                let a = d.assignment.as_mut().unwrap();
                assert_eq!(a.generation, 42);
                assert_eq!(a.secure_mode, !shared);
                assert_eq!(a.issues_credentials(), !shared && manager);
                assert_eq!(matches!(a.auth, RoadAuth::Credential { .. }), card);
                assert_eq!(a.peers.iter().any(|p| p.uri == "tcp://plain:1"), shared);
                assert!(
                    a.peers
                        .iter()
                        .any(|p| p.uri == "tcp://both:2" && p.public_key.as_deref() == Some("pin"))
                );
                if vps {
                    assert_eq!(a.relay_data, RelayData::ControlOnly);
                    assert!(!a.private_mode && a.relay_network_whitelist == Some(vec![]));
                    let relay = d.relay.as_ref().unwrap();
                    assert!(relay.auth == a.auth && relay.network_name == a.network_name);
                    assert_eq!(relay.secure_mode, !shared);
                    assert_eq!(relay.generation, 42);
                } else {
                    assert_eq!(members.get_or_insert_with(|| a.peers.clone()), &a.peers);
                }
                if card {
                    a.network_name.clear();
                    assert!(d.assign(ctx, None).is_err());
                }
            }
            Ok(())
        })
        .await
        .unwrap();
    }
}

async fn beat_main(app: &App, agent: &Agent, generation: Option<u64>, running: bool, nets: bool) {
    let mut hb = operations::hb(agent);
    hb.road.networks[0].generation = generation;
    hb.road.networks[0].running = running;
    if !nets {
        hb.road.networks.clear();
    }
    app.tx(move |ctx| heartbeat::store(ctx, Device::load(ctx.db, &hb.device_id)?, hb))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_vps_not_running_the_new_road_is_not_ready_and_gets_it_again() {
    // Review G-02 and G-01.
    let l = Lab::new().await;
    let s = l.a.child("vps", Role::S);
    let mut vps = l.connect(&s).await;
    prepare(&l.app, RoadAdmission::Credential).await;
    rekey::advance(&l.app).await.unwrap();
    until(
        &mut vps,
        |f| matches!(f, S::Assignments { assignments } if assignments[0].generation == 1),
    )
    .await;
    // Saved but EasyTier did not come up: no evidence of having moved.
    beat_main(&l.app, &s, Some(1), false, true).await;
    rekey::advance(&l.app).await.unwrap();
    assert_eq!(
        overview(&l.app).await.rekey.unwrap().state,
        RekeyState::WaitingForVps
    );
    // A minute later the same config is pushed again (no new revision, no card).
    let revision = l.device(s.id()).await.revision;
    age(&l.app, 61).await;
    rekey::advance(&l.app).await.unwrap();
    until(
        &mut vps,
        |f| matches!(f, S::Assignments { assignments } if assignments[0].generation == 1),
    )
    .await;
    assert_eq!(l.device(s.id()).await.revision, revision);
    assert!(l.app.redelivered.lock().unwrap().contains_key(s.id()));
    beat_main(&l.app, &s, Some(1), true, true).await;
    rekey::advance(&l.app).await.unwrap();
    // Running it now: no longer waiting (with only the VPS, the rekey is already complete).
    assert!(
        overview(&l.app)
            .await
            .rekey
            .is_none_or(|r| r.state == RekeyState::Moving)
    );
}

#[tokio::test]
async fn delivery_continues_after_the_progress_deadline() {
    // Review G-03: the VPS comes back after more than a week and the first card for a
    // connected member fails; the rekey's progress ends, the member still gets its card.
    let l = Lab::new().await;
    let s = l.a.child("vps", Role::S);
    let b = l.a.child("worker", Role::B);
    let _vps = l.connect(&s).await;
    let _worker = l.connect(&b).await;
    prepare(&l.app, RoadAdmission::Credential).await;
    rekey::advance(&l.app).await.unwrap();
    age(&l.app, REKEY_DONE_AFTER_SECS + 1).await;
    l.road.1.generation.store(1, Ordering::SeqCst);
    l.road.1.fail_next.store(true, Ordering::SeqCst);
    beat_main(&l.app, &s, Some(1), true, true).await;
    rekey::advance(&l.app).await.unwrap();
    assert!(
        overview(&l.app).await.rekey.is_none(),
        "progress display ends"
    );
    assert!(!l.device(b.id()).await.assigned(1));
    rekey::advance(&l.app).await.unwrap();
    assert!(l.device(b.id()).await.assigned(1));
    assert_eq!(*l.road.1.issued.lock().unwrap().last().unwrap(), 1);
}

#[tokio::test]
async fn a_new_agent_without_a_main_network_does_not_block_shared() {
    // Review G-06: only an agent that runs a main network and reports no generation is old.
    let l = Lab::new().await;
    let b = l.a.child("worker", Role::B);
    let _worker = l.connect(&b).await;
    beat_main(&l.app, &b, None, true, false).await;
    let actor = l.a.id().clone();
    let shared = hive_proto::envelope::RoadRekeyParams {
        admission: Some(RoadAdmission::Shared),
    };
    let applied = l
        .app
        .tx(move |ctx| {
            Ok(matches!(
                rekey::request(ctx, &actor, shared, None)?,
                crate::holds::Outcome::Applied
            ))
        })
        .await
        .unwrap();
    assert!(applied);
    let actor = l.a.id().clone();
    beat_main(&l.app, &b, None, true, true).await;
    let back = hive_proto::envelope::RoadRekeyParams {
        admission: Some(RoadAdmission::Credential),
    };
    let old = l
        .app
        .tx(move |ctx| {
            // Switching back to cards needs no new agent; switching to shared does.
            rekey::request(ctx, &actor, back, None)?;
            Ok(matches!(
                rekey::request(ctx, &actor, shared, None)?,
                crate::holds::Outcome::Incompatible(_)
            ))
        })
        .await
        .unwrap();
    assert!(old);
}
