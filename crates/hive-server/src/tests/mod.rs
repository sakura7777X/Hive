mod devices;
mod operations;
mod phones;
mod rekey;
mod storage;
mod v016;
mod web;

use crate::{
    config::Config,
    http::router,
    mock::MockRoadAdmin,
    now,
    roster::Device,
    state::{App, AppState},
};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
    response::Response,
};
use futures::{SinkExt, StreamExt};
use hive_crypto::{
    DeviceKey, EncKey, LetterBuilder, RootKey,
    issue::{IssuerKey, issue_badge},
    new_nonce, new_serial,
};
use hive_proto::{
    DeviceId, PublicKey, Recipient, Role,
    badge::{BadgeBody, BadgeChain, HolderKind, Issuer, default_validity_secs},
    envelope::{Action, DeskReply, Letter},
    ids::Platform,
    ws::{DeviceFrame as D, ServerFrame as S, ws_auth_message},
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async, tungstenite::Message};
use tower::ServiceExt;

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;
struct Agent {
    key: DeviceKey,
    b: BadgeBody,
    chain: BadgeChain,
}
impl Agent {
    fn admin(root: &RootKey) -> Self {
        let key = DeviceKey::generate();
        let b = badge("admin", Role::A, key.public(), Issuer::Root);
        let chain = issue_badge(IssuerKey::Root(root), b.clone()).unwrap();
        Self { key, b, chain }
    }

    fn issue(&self, b: BadgeBody) -> BadgeChain {
        issue_badge(
            IssuerKey::Device {
                key: &self.key,
                chain: &self.chain,
            },
            b,
        )
        .unwrap()
    }
    fn id(&self) -> &DeviceId {
        &self.b.device_id
    }
    fn writer(&self) -> LetterBuilder<'_> {
        LetterBuilder {
            key: &self.key,
            chain: &self.chain,
            from: self.id(),
        }
    }
    fn letter(&self, to: Recipient, action: Action, p: &impl Serialize) -> Letter {
        self.writer().letter(to, action, p, now(), 60, None, None)
    }
    fn child(&self, id: &str, role: Role) -> Self {
        let key = DeviceKey::generate();
        let mut b = badge(id, role, key.public(), Issuer::Device(self.id().clone()));
        if role == Role::C {
            b.manager = Some(self.id().clone());
        }
        let chain = self.issue(b.clone());
        Self { key, b, chain }
    }
    fn notice(&self, target: &Agent) -> D {
        let r = hive_proto::revocation::Revocation {
            v: 1,
            id: new_nonce(),
            target_device: target.id().clone(),
            target_pubkey: target.key.public(),
            target_role: target.b.role,
            target_manager: target.b.manager.clone(),
            reason: String::new(),
            issuer: Issuer::Device(self.id().clone()),
            issued_at: now(),
        };
        D::PublishRevocation {
            notice: hive_proto::revocation::RevocationNotice {
                revocation: self.key.sign(&r),
                issuer_chain: self.chain.clone(),
            },
        }
    }
}
fn badge(id: &str, role: Role, pubkey: PublicKey, issuer: Issuer) -> BadgeBody {
    BadgeBody {
        v: 1,
        device_id: id.parse().unwrap(),
        name: id.into(),
        role,
        manager: None,
        holder: HolderKind::Agent,
        pubkey,
        enc_pubkey: Some(EncKey::generate().public()),
        issuer,
        issued_at: now() - 1,
        valid_until: now() + default_validity_secs(role),
        serial: new_serial(),
    }
}
struct Lab {
    app: App,
    router: Router,
    root: RootKey,
    a: Agent,
    update: DeviceKey,
    road: Arc<MockRoadAdmin>,
    url: String,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Lab {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Lab {
    async fn state(root: &RootKey, update: &DeviceKey, road: Arc<MockRoadAdmin>) -> App {
        let tmp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        Config::init(
            tmp.path().into(),
            "https://hive.example.com".parse().unwrap(),
            root.public(),
        )
        .await
        .unwrap();
        let mut c = Config::load(&tmp.path().join("hive-server.toml")).unwrap();
        c.update_pubkey = Some(update.public());
        let mut app = AppState::new(c, road).await.unwrap();
        let state = Arc::get_mut(&mut app).unwrap();
        state.geo = Arc::new(crate::geo::NoopLookup);
        state.test_dir = Some(tmp);
        app
    }

    async fn offline() -> (App, Agent, Agent) {
        let root = RootKey::from_seed_for_tests(hive_crypto::random_bytes());
        let a = Agent::admin(&root);
        let b = a.child("worker", Role::B);
        let app = Self::state(
            &root,
            &DeviceKey::generate(),
            Arc::new(MockRoadAdmin::default()),
        )
        .await;
        app.tx(move |ctx| {
            for d in [&a, &b] {
                Device::register(ctx, d.b.clone(), d.chain.clone())?.save(ctx)?;
            }
            Ok((a, b))
        })
        .await
        .map(|(a, b)| (app, a, b))
        .unwrap()
    }

    /// A desk without a listener, with every key the tests may need.
    async fn offline_parts() -> (App, Agent, RootKey, DeviceKey, Arc<MockRoadAdmin>) {
        let root = RootKey::from_seed_for_tests(hive_crypto::random_bytes());
        let a = Agent::admin(&root);
        let update = DeviceKey::generate();
        let road = Arc::new(MockRoadAdmin::default());
        let app = Self::state(&root, &update, road.clone()).await;
        (app, a, root, update, road)
    }

    async fn new() -> Self {
        let (app, a, root, update, road) = Self::offline_parts().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/api/v1/device/ws", listener.local_addr().unwrap());
        let router = router(app.clone());
        let service = router.clone();
        let task = tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });
        Self {
            app,
            router,
            root,
            a,
            update,
            road,
            url,
            task,
        }
    }
    async fn hello(&self, agent: &Agent, valid: bool) -> Socket {
        let (mut ws, _) = connect_async(&self.url).await.unwrap();
        let S::Challenge { nonce, .. } = recv(&mut ws).await else {
            panic!()
        };
        let mut sig = agent.key.sign_raw(&ws_auth_message(&nonce, agent.id()));
        if !valid {
            sig.0[0] ^= 1;
        }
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
        ws
    }
    async fn connect(&self, agent: &Agent) -> Socket {
        let mut ws = self.hello(agent, true).await;
        assert!(matches!(recv(&mut ws).await,S::Welcome{device_id,..} if &device_id==agent.id()));
        ws
    }
    async fn device(&self, id: &DeviceId) -> Device {
        let id = id.clone();
        self.app
            .tx(move |ctx| Device::load(ctx.db, &id))
            .await
            .unwrap()
    }
    async fn request(&self, path: &str, body: Option<Value>, cookie: &str) -> Response {
        let path = if let Some(suffix) = path.strip_prefix('@') {
            format!("/_p/{}/ui/v1/{}", self.app.config.web.entry_token, suffix)
        } else {
            path.to_string()
        };
        let req = Request::builder()
            .uri(path)
            .method(if body.is_some() { "POST" } else { "GET" })
            .header("cookie", cookie)
            .header("content-type", "application/json")
            .body(Body::from(body.map(|v| v.to_string()).unwrap_or_default()))
            .unwrap();
        self.router.clone().oneshot(req).await.unwrap()
    }
}
async fn body<T: DeserializeOwned>(r: Response) -> T {
    assert_eq!(r.status(), StatusCode::OK);
    serde_json::from_slice(&to_bytes(r.into_body(), usize::MAX).await.unwrap()).unwrap()
}
async fn send(ws: &mut Socket, f: D) {
    ws.send(Message::Text(serde_json::to_string(&f).unwrap().into()))
        .await
        .unwrap();
}
async fn recv(ws: &mut Socket) -> S {
    let m = timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    serde_json::from_str(m.to_text().unwrap()).unwrap()
}
async fn until(ws: &mut Socket, test: impl Fn(&S) -> bool) -> S {
    for _ in 0..32 {
        let f = recv(ws).await;
        if test(&f) {
            return f;
        }
        assert!(!matches!(f, S::Error { .. }), "unexpected refusal");
    }
    panic!("missing frame")
}
async fn refused(mut ws: Socket) {
    assert!(!matches!(
        timeout(Duration::from_secs(3), ws.next()).await.unwrap(),
        Some(Ok(Message::Text(_)))
    ));
}
async fn desk(ws: &mut Socket, a: &Agent, action: Action, p: Value) -> bool {
    desk_reply(ws, a, action, p).await.ok
}
async fn desk_reply(ws: &mut Socket, a: &Agent, action: Action, p: Value) -> DeskReply {
    send(
        ws,
        D::Send {
            client_ref: 1,
            letter: a.letter(Recipient::Server, action, &p),
            body_b64: None,
        },
    )
    .await;
    let S::DeskReply { reply, .. } = until(ws, |f| matches!(f, S::DeskReply { .. })).await else {
        unreachable!()
    };
    reply
}
