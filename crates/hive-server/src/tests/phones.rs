//! Phones and the owner's card group (D-27).

use super::*;
use crate::{fallback, phone, rekey};
use hive_proto::{
    envelope::{ErrorCode, PhoneConfig},
    heartbeat::{Heartbeat, PeerLink},
    limits::{
        FALLBACK_RESTART_GRACE_SECS, PHONE_CARD_TTL_SECS, PHONE_WARN_BEFORE_SECS, PHONES_MAX,
    },
    net::{OWN_GROUP, PathKind, RekeyReason, RoadAdmission},
    ui::{PhoneList, PhoneState},
};
use std::sync::atomic::Ordering;
use tokio::sync::Notify;

async fn add(ws: &mut Socket, by: &Agent, name: &str) -> PhoneConfig {
    let r = desk_reply(ws, by, Action::PhoneAdd, json!({ "name": name })).await;
    assert!(r.ok, "{:?}", r.error);
    serde_json::from_value(r.result).unwrap()
}

fn card(c: &PhoneConfig) -> String {
    let t: toml::Table = c.config.parse().unwrap();
    t["secure_mode"]["local_private_key"]
        .as_str()
        .unwrap()
        .into()
}

async fn phones(app: &App) -> PhoneList {
    app.tx(|ctx| phone::view(ctx)).await.unwrap()
}

async fn refusal(ws: &mut Socket, by: &Agent, action: Action, p: Value) -> ErrorCode {
    let r = desk_reply(ws, by, action, p).await;
    assert!(!r.ok && r.result.is_null());
    r.error.unwrap().code
}

#[tokio::test]
async fn the_owner_adds_renews_and_removes_a_phone() {
    let l = Lab::new().await;
    let x = l.a.child("owner", Role::X);
    let b = l.a.child("worker", Role::B);
    let mut owner = l.connect(&x).await;
    let mut worker = l.connect(&b).await;
    l.app.retire().await.unwrap();
    let devices = l.road.0.lock().unwrap().len();

    let c = add(&mut owner, &x, " 我的 iPhone ").await;
    assert_eq!(c.phone.name, "我的 iPhone");
    assert!(c.phone.id.as_str().starts_with("phone-"));
    assert_eq!(c.file_name, format!("hive-{}.toml", c.phone.id));
    let t: toml::Table = c.config.parse().unwrap();
    assert_eq!(t["hostname"].as_str(), Some(c.phone.id.as_str()));
    assert_eq!(
        t["ipv4"].as_str(),
        Some(format!("{}/24", c.phone.ipv4).as_str())
    );
    // Both VPS nodes: the introducer and the standby relay.
    let peers: Vec<_> = t["peer"].as_array().unwrap().iter().collect();
    assert_eq!(
        peers
            .iter()
            .map(|p| p["uri"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "tcp://hive.example.com:11010",
            "tcp://hive.example.com:11020"
        ]
    );
    let issued = |l: &Lab| {
        l.road
            .0
            .lock()
            .unwrap()
            .values()
            .find(|c| c.ttl_secs == PHONE_CARD_TTL_SECS as u64)
            .cloned()
    };
    let first = issued(&l).unwrap();
    assert!(!first.allow_relay && first.reusable);
    assert_eq!(first.groups, [OWN_GROUP]);

    // The card itself is nowhere on the desk, and the address is nobody else's.
    let secret = card(&c);
    let ip = c.phone.ipv4.clone();
    let next = l.a.child("later", Role::B);
    let _next = l.connect(&next).await;
    l.app
        .tx(move |ctx| {
            for table in ["records", "audit", "notifications", "mail", "retire"] {
                let mut rows = ctx.db.prepare(&format!("SELECT * FROM {table}"))?;
                let n = rows.column_count();
                let mut rows = rows.query([])?;
                while let Some(row) = rows.next()? {
                    for i in 0..n {
                        let text = format!("{:?}", row.get_ref(i)?);
                        assert!(!text.contains(&secret), "{table}");
                        if let Ok(text) = row.get_ref(i)?.as_str() {
                            assert!(!text.contains(&secret), "{table}");
                        }
                    }
                }
            }
            let ips: Vec<_> = Device::all(ctx.db)?.iter().filter_map(Device::ip).collect();
            assert!(!ips.contains(&ip), "{ips:?}");
            Ok(())
        })
        .await
        .unwrap();

    // Only A and X, whatever they ask.
    let id = json!({ "phone": c.phone.id });
    for (action, p) in [
        (Action::PhoneAdd, json!({"name":"x"})),
        (Action::PhoneRenew, id.clone()),
        (Action::PhoneRemove, id.clone()),
    ] {
        assert_eq!(
            refusal(&mut worker, &b, action, p).await,
            ErrorCode::Forbidden
        );
    }
    for (ws, status) in [(&mut owner, 200), (&mut worker, 403)] {
        send(
            ws,
            D::UiQuery {
                query_ref: 1,
                path: "/ui/v1/phones".into(),
            },
        )
        .await;
        let S::UiAnswer { status: got, .. } = until(ws, |f| matches!(f, S::UiAnswer { .. })).await
        else {
            unreachable!()
        };
        assert_eq!(got, status);
    }
    for bad in ["", "  ", "a\nb", &"长".repeat(33)] {
        let code = refusal(&mut owner, &x, Action::PhoneAdd, json!({ "name": bad })).await;
        assert_eq!(code, ErrorCode::Invalid, "{bad:?}");
    }

    // A new file: same phone, another card, and the old one stops working.
    let r = desk_reply(&mut owner, &x, Action::PhoneRenew, id.clone()).await;
    let again: PhoneConfig = serde_json::from_value(r.result).unwrap();
    assert_eq!(
        (&again.phone.id, &again.phone.ipv4),
        (&c.phone.id, &c.phone.ipv4)
    );
    assert_ne!(card(&again), card(&c));
    l.app.retire().await.unwrap();
    assert!(!l.road.0.lock().unwrap().contains_key(&first.credential_id));
    assert!(issued(&l).is_some());

    assert!(desk(&mut owner, &x, Action::PhoneRemove, id.clone()).await);
    l.app.retire().await.unwrap();
    assert!(phones(&l.app).await.phones.is_empty() && issued(&l).is_none());
    assert_eq!(
        l.road.0.lock().unwrap().len(),
        devices + 1,
        "only the later worker"
    );
    for action in [Action::PhoneRenew, Action::PhoneRemove] {
        assert_eq!(
            refusal(&mut owner, &x, action, id.clone()).await,
            ErrorCode::NotFound
        );
    }

    let mut admin = l.connect(&l.a).await;
    for i in 0..PHONES_MAX {
        add(&mut admin, &l.a, &format!("p{i}")).await;
    }
    let code = refusal(
        &mut admin,
        &l.a,
        Action::PhoneAdd,
        json!({"name":"one more"}),
    )
    .await;
    assert_eq!(code, ErrorCode::Conflict);
}

async fn lock(app: &App, mode: RoadAdmission) {
    app.tx(move |ctx| rekey::prepare(ctx, mode, RekeyReason::Manual, None))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_changed_lock_needs_a_new_file_and_a_shared_password_allows_no_phones() {
    let l = Lab::new().await;
    let s = l.a.child("vps", Role::S);
    let x = l.a.child("owner", Role::X);
    let _vps = l.connect(&s).await;
    let mut owner = l.connect(&x).await;
    let c = add(&mut owner, &x, "phone").await;
    let id = json!({ "phone": c.phone.id });
    assert_eq!(phones(&l.app).await.phones[0].state, PhoneState::Ready);

    lock(&l.app, RoadAdmission::Credential).await;
    assert_eq!(phones(&l.app).await.phones[0].state, PhoneState::Reimport);
    l.app.retire().await.unwrap();
    // The VPS is not on the new network yet: a card made now would belong to the old one.
    let code = refusal(&mut owner, &x, Action::PhoneRenew, id.clone()).await;
    assert_eq!(code, ErrorCode::Conflict);
    rekey::advance(&l.app).await.unwrap();
    let mut hb = operations::hb(&s);
    hb.road.networks[0].generation = Some(1);
    store(&l.app, &s, hb).await;
    let r = desk_reply(&mut owner, &x, Action::PhoneRenew, id.clone()).await;
    let again: PhoneConfig = serde_json::from_value(r.result).unwrap();
    let name = |c: &PhoneConfig| {
        let t: toml::Table = c.config.parse().unwrap();
        t["network_identity"]["network_name"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_ne!(name(&again), name(&c), "the new network");

    lock(&l.app, RoadAdmission::Shared).await;
    let list = phones(&l.app).await;
    assert!(!list.available && list.phones[0].state == PhoneState::Reimport);
    for (action, p) in [
        (Action::PhoneAdd, json!({"name":"x"})),
        (Action::PhoneRenew, id.clone()),
    ] {
        assert_eq!(
            refusal(&mut owner, &x, action, p).await,
            ErrorCode::Conflict
        );
    }
    assert!(desk(&mut owner, &x, Action::PhoneRemove, id).await);
}

#[tokio::test]
async fn a_card_made_while_the_lock_changes_is_thrown_away() {
    let l = Lab::new().await;
    let mut admin = l.connect(&l.a).await;
    let resume = Arc::new(Notify::new());
    *l.road.1.pause.lock().unwrap() = Some(resume.clone());
    send(
        &mut admin,
        D::Send {
            client_ref: 9,
            letter: l
                .a
                .letter(Recipient::Server, Action::PhoneAdd, &json!({"name":"p"})),
            body_b64: None,
        },
    )
    .await;
    timeout(Duration::from_secs(5), l.road.1.started.notified())
        .await
        .unwrap();
    lock(&l.app, RoadAdmission::Credential).await;
    resume.notify_one();
    let S::DeskReply { reply, .. } = until(&mut admin, |f| matches!(f, S::DeskReply { .. })).await
    else {
        unreachable!()
    };
    assert_eq!(reply.error.unwrap().code, ErrorCode::Conflict);
    l.app.retire().await.unwrap();
    assert!(l.road.0.lock().unwrap().is_empty());
    assert!(phones(&l.app).await.phones.is_empty());

    // EasyTier refuses: nothing is stored and the owner gets words, not a code.
    l.road.1.fail_next.store(true, Ordering::SeqCst);
    l.app
        .tx(|ctx| {
            Ok(ctx.db.execute(
                "DELETE FROM records WHERE bucket='system' AND id='rekey'",
                [],
            )?)
        })
        .await
        .unwrap();
    let code = refusal(&mut admin, &l.a, Action::PhoneAdd, json!({"name":"p"})).await;
    assert_eq!(code, ErrorCode::Conflict);
    assert!(phones(&l.app).await.phones.is_empty());
}

#[tokio::test]
async fn only_the_owners_computers_carry_the_group_and_old_cards_are_replaced_once() {
    let l = Lab::new().await;
    let x = l.a.child("owner", Role::X);
    let b = l.a.child("worker", Role::B);
    let _x = l.connect(&x).await;
    let _b = l.connect(&b).await;
    let groups = |d: &Device| {
        l.road.0.lock().unwrap()[d.credential.as_ref().unwrap()]
            .groups
            .clone()
    };
    let (dx, db_) = (l.device(x.id()).await, l.device(b.id()).await);
    assert!(groups(&dx) == [OWN_GROUP] && dx.own_card);
    assert!(groups(&db_).is_empty() && !db_.own_card);
    let count = || l.road.1.issued.lock().unwrap().len();
    let before = count();
    let _again = l.connect(&x).await;
    assert_eq!(count(), before, "nothing to replace");

    // A card from before 0.1.8.
    let id = x.id().clone();
    l.app
        .tx(move |ctx| {
            let mut d = Device::load(ctx.db, &id)?;
            d.own_card = false;
            d.save(ctx)
        })
        .await
        .unwrap();
    // It gets in with the card it has, whatever EasyTier does; the new one comes later, once.
    l.road.1.fail_next.store(true, Ordering::SeqCst);
    let _again = l.connect(&x).await;
    assert_eq!(count(), before);
    assert!(l.app.renew(x.id().clone()).await.is_err());
    assert!(l.device(x.id()).await.credential == dx.credential);
    for _ in 0..2 {
        l.app.renew(x.id().clone()).await.unwrap();
    }
    assert_eq!(count(), before + 1);
    let now = l.device(x.id()).await;
    assert!(now.own_card && now.credential != dx.credential);
}

fn link(id: &DeviceId, path: PathKind) -> PeerLink {
    PeerLink {
        device: Some(id.clone()),
        ipv4: None,
        path,
        latency_ms: None,
        loss_pct: None,
    }
}

async fn store(app: &App, from: &Agent, hb: Heartbeat) {
    let id = from.id().clone();
    app.tx(move |ctx| crate::heartbeat::store(ctx, Device::load(ctx.db, &id)?, hb))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_phone_the_owners_computer_cannot_reach_counts_for_the_standby_relay() {
    let l = Lab::new().await;
    let s = l.a.child("vps", Role::S);
    let x = l.a.child("owner", Role::X);
    let b = l.a.child("worker", Role::B);
    let _s = l.connect(&s).await;
    let mut owner = l.connect(&x).await;
    let _b = l.connect(&b).await;
    let p = add(&mut owner, &x, "我的手机").await.phone.id;
    // Long after the desk started, with fresh reports from everybody.
    let observe = async || {
        l.app
            .tx(|ctx| {
                let t = now() + FALLBACK_RESTART_GRACE_SECS;
                for mut d in Device::all(ctx.db)? {
                    d.seen = Some(t);
                    d.save(ctx)?;
                }
                fallback::observe(ctx, t)
            })
            .await
            .unwrap()
    };
    let online = async || phones(&l.app).await.phones[0].online;
    let (sid, xid, bid) = (s.id(), x.id(), b.id());
    let through_b = || PathKind::Member {
        via: Some(bid.clone()),
    };
    let say = async |who: &Agent, others: &[&DeviceId], phone: Option<PathKind>| {
        let mut hb = operations::hb(who);
        hb.road.networks[0].peers = others
            .iter()
            .map(|id| link(id, PathKind::Direct))
            .chain(phone.map(|way| link(&p, way)))
            .collect();
        store(&l.app, who, hb).await;
    };

    // Away: a route the others still list means nothing.
    say(&s, &[xid, bid], None).await;
    say(&x, &[sid, bid], Some(PathKind::Unreachable)).await;
    say(&b, &[sid, xid], Some(PathKind::Direct)).await;
    assert!(observe().await.unreachable.is_empty() && !online().await);

    // On the road, but the computer cannot reach it (or does not see it at all).
    say(&s, &[xid, bid], Some(PathKind::Direct)).await;
    for way in [Some(PathKind::Unreachable), None] {
        say(&x, &[sid, bid], way).await;
        let o = observe().await;
        let words: Vec<_> = o.unreachable.values().map(|(_, w)| w.clone()).collect();
        assert_eq!(words, ["owner 和手机 我的手机 互相连不上"]);
    }
    assert!(online().await);
    // A worker that cannot reach the phone is nobody's problem.
    say(&b, &[sid, xid], None).await;
    say(&x, &[sid, bid], Some(PathKind::Direct)).await;
    let o = observe().await;
    assert!(o.unreachable.is_empty() && o.holds_without_relay);

    // Reached through the standby relay only: that must stay on. Through a public relay or a
    // worker it need not.
    for (way, holds) in [
        (PathKind::Fallback, false),
        (
            PathKind::PublicRelay {
                node: "p1".into(),
                uri: None,
            },
            true,
        ),
        (through_b(), false),
    ] {
        let mut hb = operations::hb(&x);
        let net = &mut hb.road.networks[0];
        net.relays = vec!["p1".into()];
        net.peers = [(sid, PathKind::Direct), (bid, PathKind::Direct), (&p, way)]
            .map(|(id, path)| link(id, path))
            .into();
        store(&l.app, &x, hb).await;
        let o = observe().await;
        assert!(o.unreachable.is_empty());
        assert_eq!(o.holds_without_relay, holds);
    }
    // "Through the worker" is good enough once the worker itself has a way of its own.
    say(&b, &[sid, xid], Some(PathKind::Direct)).await;
    say(&x, &[sid, bid], Some(through_b())).await;
    assert!(observe().await.holds_without_relay);
}

#[tokio::test]
async fn the_owner_is_reminded_once_before_a_card_runs_out() {
    let l = Lab::new().await;
    let mut admin = l.connect(&l.a).await;
    add(&mut admin, &l.a, "我的手机").await;
    let remind = async |left: i64| {
        l.app
            .tx(move |ctx| {
                ctx.db.execute(
                    "UPDATE records SET doc=json_set(doc,'$.expires',?) WHERE bucket='phone'",
                    [now() + left],
                )?;
                phone::remind(ctx)?;
                Ok(ctx.db.query_row(
                    "SELECT count(*) FROM notifications WHERE doc LIKE '%phone_expiring%'",
                    [],
                    |r| r.get::<_, u32>(0),
                )?)
            })
            .await
            .unwrap()
    };
    assert_eq!(remind(PHONE_WARN_BEFORE_SECS + 60).await, 0);
    assert_eq!(remind(PHONE_WARN_BEFORE_SECS - 60).await, 1);
    assert_eq!(remind(3600).await, 1);
    assert_eq!(remind(-60).await, 1);
    assert_eq!(phones(&l.app).await.phones[0].state, PhoneState::Expired);
}
