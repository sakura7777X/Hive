use super::*;
use crate::{db, fallback, road};
use hive_proto::{
    envelope::FallbackMode,
    net::{RelayData, RoadAdmission, RoadAuth},
};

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
