use super::*;
use crate::{audit, backup, db::Db, heartbeat};
use hive_proto::{audit::AuditKind, heartbeat::Metrics};

#[tokio::test]
async fn backup_and_tamper_detection() {
    let l = Lab::new().await;
    let path = l.app.config.data_dir.join("backup.db");
    let out = path.clone();
    l.app
        .tx(|ctx| {
            ctx.audit(AuditKind::Enroll, None, None, "first")?;
            ctx.audit(AuditKind::Login, None, None, "second")
        })
        .await
        .unwrap();
    l.app
        .db
        .run(move |db| {
            audit::check(db)?;
            backup::backup(db, &out)?;
            assert!(backup::backup(db, &out).is_err());
            let tx = db.transaction()?;
            tx.execute("DELETE FROM audit WHERE seq=2", [])?;
            tx.commit()?;
            assert!(audit::check(db).is_err());
            Ok(())
        })
        .await
        .unwrap();
    Db::open(path, false)
        .await
        .unwrap()
        .run(|db| {
            audit::check(db)?;
            db.execute(
                "UPDATE audit SET event=json_set(event,'$.summary','changed') WHERE seq=1",
                [],
            )?;
            assert!(audit::check(db).is_err());
            Ok(())
        })
        .await
        .unwrap();
    assert!(
        Config::init(
            l.app.config.data_dir.clone(),
            l.app.config.public_url.clone(),
            l.root.public()
        )
        .await
        .is_err()
    );
}
#[tokio::test]
async fn rollup_and_retention() {
    let l = Lab::new().await;
    l.app
        .tx(|ctx| {
            let db = ctx.db;
            let t = now() / 300 * 300 - 600;
            let mut m = Metrics {
                cpu_pct: 10.,
                mem_used: 1,
                mem_total: 4,
                disk_used: 30,
                disk_total: 50,
                net_rx_bps: 200,
                net_tx_bps: 10,
                uptime_secs: 300,
                load1: None,
            };
            for at in [t, t - 2 * 86400, t - 31 * 86400] {
                heartbeat::sample(db, "test", at, &m)?;
            }
            m.cpu_pct = 30.;
            heartbeat::sample(db, "test", t + 30, &m)?;
            heartbeat::rollup(db, now())?;
            let day = heartbeat::history(db, "test", false)?;
            let month = heartbeat::history(db, "test", true)?;
            assert_eq!(day.len(), 2);
            assert_eq!(month.len(), 2);
            assert_eq!(month[1].cpu_pct, 20.);
            assert_eq!(month[0].mem_pct, 25.);
            assert_eq!(
                db.query_row("SELECT count(*) FROM metrics", [], |r| r.get::<_, i64>(0))?,
                4
            );
            Ok(())
        })
        .await
        .unwrap();
}
#[tokio::test]
async fn credential_overlap_until_applied() {
    let l = Lab::new().await;
    let b = l.a.child("worker", Role::B);
    let mut ws = l.connect(&b).await;
    let id = b.id().clone();
    l.app
        .tx(move |ctx| {
            let mut d = Device::load(ctx.db, &id)?;
            d.expires = now() + 600;
            d.save(ctx)
        })
        .await
        .unwrap();
    l.app.renew(b.id().clone()).await.unwrap();
    until(
        &mut ws,
        |f| matches!(f,S::Assignments{assignments} if assignments[0].revision==2),
    )
    .await;
    l.app.retire().await.unwrap();
    assert_eq!(l.road.0.lock().unwrap().len(), 2);
    send(
        &mut ws,
        D::AssignmentApplied {
            id: "main".into(),
            revision: 2,
        },
    )
    .await;
    timeout(Duration::from_secs(3), l.app.cleanup.notified())
        .await
        .unwrap();
    l.app.retire().await.unwrap();
    assert_eq!(l.road.0.lock().unwrap().len(), 1);
}
