//! Calling other agents directly over the road (mutual TLS with pinned keys).
//! No-TUN devices reach peers through EasyTier's local SOCKS5 proxy.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hive_crypto::DeviceKey;
use hive_proto::envelope::{ErrorBody, Letter, Reply};
use hive_proto::exec::ExecEvent;
use hive_proto::signed::Signed;

use crate::tls::PinStore;

#[derive(Clone)]
pub struct PeerClient {
    http: reqwest::Client,
}

impl PeerClient {
    /// `socks5_base`: on a no-TUN device, our peer port; each network has its own local
    /// proxy and the destination's address picks it (`hive_et::config::socks5_port`).
    pub fn new(
        key: &DeviceKey,
        pins: Arc<PinStore>,
        socks5_base: Option<u16>,
    ) -> anyhow::Result<Self> {
        let tls = crate::tls::client_config(key, pins)?;
        let mut b = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .pool_idle_timeout(Duration::from_secs(60))
            .no_proxy();
        if let Some(base) = socks5_base {
            b = b.proxy(reqwest::Proxy::custom(move |url| {
                let host = url.host_str()?;
                let port = hive_et::config::socks5_port(base, host);
                format!("socks5h://127.0.0.1:{port}")
                    .parse::<reqwest::Url>()
                    .ok()
            }));
        }
        Ok(Self { http: b.build()? })
    }

    /// Whether the peer itself answered with a typed [`ErrorBody`] (regardless of status
    /// code: 403 `Forbidden`, 503 `Unavailable`, 500 `Internal`, etc.).
    ///
    /// Rule: a typed `ErrorBody` from the authenticated peer is final and must **not** be
    /// re-sent through the front desk — commands and uploads especially must never run or
    /// apply twice, and detouring a refusal hides the peer's reason (on the real network a
    /// 403 came back as 502/422 after the detour). Only when the peer did not answer
    /// (connection failure, timeout, TLS failure, or an untyped response such as a
    /// plain-text 502) does the caller fall back to the desk.
    pub fn answered(e: &anyhow::Error) -> bool {
        e.downcast_ref::<ErrorBody>().is_some()
    }

    fn url(ip: IpAddr, port: u16, path: &str) -> String {
        match ip {
            IpAddr::V4(v4) => format!("https://{v4}:{port}{path}"),
            IpAddr::V6(v6) => format!("https://[{v6}]:{port}{path}"),
        }
    }

    async fn check(resp: reqwest::Response) -> anyhow::Result<reqwest::Response> {
        if resp.status().is_success() {
            return Ok(resp);
        }
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        // The peer's own typed refusal (e.g. forbidden): keep it typed, see `answered`.
        if let Ok(body) = serde_json::from_str::<ErrorBody>(&text) {
            return Err(body.into());
        }
        anyhow::bail!(
            "peer answered {status}: {}",
            text.chars().take(300).collect::<String>()
        )
    }

    /// A plain letter (status, ps, list, delete, grants, requests…).
    pub async fn letter(
        &self,
        ip: IpAddr,
        port: u16,
        letter: &Letter,
    ) -> anyhow::Result<Signed<Reply>> {
        let resp = self
            .http
            .post(Self::url(ip, port, "/peer/v1/letter"))
            .timeout(Duration::from_secs(60))
            .json(letter)
            .send()
            .await?;
        Ok(Self::check(resp).await?.json().await?)
    }

    /// Upload: the letter rides in a header, the file streams as the body.
    pub async fn put(
        &self,
        ip: IpAddr,
        port: u16,
        letter: &Letter,
        body: reqwest::Body,
    ) -> anyhow::Result<Signed<Reply>> {
        let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(letter)?);
        let resp = self
            .http
            .post(Self::url(ip, port, "/peer/v1/put"))
            .header("hive-letter", header)
            .body(body)
            .send()
            .await?;
        Ok(Self::check(resp).await?.json().await?)
    }

    /// Download: returns the streaming response (body = file bytes).
    pub async fn get(
        &self,
        ip: IpAddr,
        port: u16,
        letter: &Letter,
    ) -> anyhow::Result<reqwest::Response> {
        let resp = self
            .http
            .post(Self::url(ip, port, "/peer/v1/get"))
            .json(letter)
            .send()
            .await?;
        Self::check(resp).await
    }

    /// Run a command; `on_event` receives the streamed output.
    pub async fn exec(
        &self,
        ip: IpAddr,
        port: u16,
        letter: &Letter,
        mut on_event: impl FnMut(ExecEvent),
    ) -> anyhow::Result<()> {
        use futures::StreamExt;
        let resp = self
            .http
            .post(Self::url(ip, port, "/peer/v1/exec"))
            .json(letter)
            .send()
            .await?;
        let resp = Self::check(resp).await?;
        let mut stream = resp.bytes_stream();
        let mut buf = Vec::new();
        while let Some(chunk) = stream.next().await {
            buf.extend_from_slice(&chunk?);
            while let Some(pos) = buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = buf.drain(..=pos).collect();
                if let Ok(ev) = serde_json::from_slice::<ExecEvent>(&line) {
                    on_event(ev);
                }
            }
        }
        Ok(())
    }

    pub(crate) async fn line_download(
        &self,
        ip: IpAddr,
        port: u16,
        request: &crate::update::LineDownload,
    ) -> anyhow::Result<reqwest::Response> {
        self.http
            .post(Self::url(ip, port, "/peer/v1/line/update"))
            .json(request)
            .timeout(Duration::from_secs(300))
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("private line download failed"))
    }

    /// C → its B: enrollment over the private line (no badge yet).
    pub async fn line_post<T: serde::Serialize, R: serde::de::DeserializeOwned>(
        &self,
        ip: IpAddr,
        port: u16,
        path: &str,
        body: &T,
    ) -> anyhow::Result<R> {
        let resp = self
            .http
            .post(Self::url(ip, port, path))
            .json(body)
            .timeout(Duration::from_secs(60))
            .send()
            .await?;
        Ok(Self::check(resp).await?.json().await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hive_proto::envelope::ErrorCode;

    fn response(status: u16, body: &str) -> reqwest::Response {
        axum::http::Response::builder()
            .status(status)
            .body(body.to_owned())
            .unwrap()
            .into()
    }

    #[tokio::test]
    async fn a_typed_refusal_is_final_and_a_bare_failure_is_not() {
        let refused = r#"{"code":"forbidden","message":"c1 may not use files.public here"}"#;
        let e = PeerClient::check(response(403, refused)).await.unwrap_err();
        assert!(PeerClient::answered(&e));
        assert_eq!(
            e.downcast_ref::<ErrorBody>().unwrap().code,
            ErrorCode::Forbidden
        );
        let unavailable = r#"{"code":"unavailable","message":"busy right now"}"#;
        let e = PeerClient::check(response(503, unavailable))
            .await
            .unwrap_err();
        assert!(PeerClient::answered(&e));
        assert_eq!(
            e.downcast_ref::<ErrorBody>().unwrap().code,
            ErrorCode::Unavailable
        );
        // A proxy's or an old peer's plain error page is not the device's answer.
        let e = PeerClient::check(response(502, "Bad Gateway"))
            .await
            .unwrap_err();
        assert!(!PeerClient::answered(&e));
        assert!(PeerClient::check(response(200, "{}")).await.is_ok());
    }
}

#[cfg(test)]
pub(crate) mod fallback_test_harness {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use axum::Router;
    use axum::extract::ws::{Message as AxumWsMsg, WebSocket, WebSocketUpgrade};
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Response};
    use axum::routing::{get, post};
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use hive_crypto::RootKey;
    use hive_crypto::issue::{IssuerKey, issue_badge};
    use hive_proto::badge::{BadgeBody, HolderKind, Issuer};
    use hive_proto::envelope::{Action, DeskReply, ErrorBody, ErrorCode};
    use hive_proto::exec::ExecResult;
    use hive_proto::files::{PutParams, PutResult};
    use hive_proto::ids::{DeviceId, Recipient, Role};
    use hive_proto::ws::{DeviceFrame, PeerEntry, ServerFrame};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::service::TowerToHyperService;
    use tokio::task::JoinHandle;

    use crate::agent::Agent;
    use crate::config::{AgentConfig, NoTun};
    use crate::identity::Identity;

    #[derive(Clone, Copy, Debug)]
    pub(crate) enum FakePeerMode {
        Typed403,
        Typed503,
        Plain502,
        ConnectionFailed,
    }

    pub(crate) struct FallbackHarness {
        _dir: tempfile::TempDir,
        pub(crate) sender: Arc<Agent>,
        pub(crate) peer_id: DeviceId,
        peer_entry: PeerEntry,
        peer_port: u16,
        closed_port: u16,
        mode: Arc<Mutex<FakePeerMode>>,
        peer_calls: Arc<AtomicUsize>,
        desk_calls: Arc<AtomicUsize>,
        tasks: Vec<JoinHandle<()>>,
    }

    impl Drop for FallbackHarness {
        fn drop(&mut self) {
            for t in &self.tasks {
                t.abort();
            }
        }
    }

    impl FallbackHarness {
        pub(crate) async fn new() -> Self {
            crate::tls::install_provider();
            let dir = tempfile::tempdir().unwrap();
            let root = RootKey::from_seed_for_tests(hive_crypto::random_bytes());

            // 1) Start a local WebSocket fake front desk that counts relayed device letters.
            let desk_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let desk_addr = desk_listener.local_addr().unwrap();
            let desk_url = format!("http://{desk_addr}");

            // Create sender and peer agents with NoTun::Never so PeerClient connects directly
            // to 127.0.0.1:<peer_port> over pinned mTLS without needing EasyTier/SOCKS5.
            let make_agent = |name: &str, server: Option<String>| {
                let agent = Agent::open(AgentConfig {
                    state_dir: Some(dir.path().join(name)),
                    no_tun: NoTun::Never,
                    ..Default::default()
                })
                .unwrap();
                let mut id =
                    Identity::create(&agent.paths, name.parse().unwrap(), name.into()).unwrap();
                id.root = Some(root.public());
                id.server = server;
                let badge = BadgeBody {
                    v: 1,
                    device_id: id.device_id.clone(),
                    name: name.into(),
                    role: Role::A,
                    manager: None,
                    holder: HolderKind::Agent,
                    pubkey: id.key.public(),
                    enc_pubkey: Some(id.enc.public()),
                    issuer: Issuer::Root,
                    issued_at: crate::now() - 3600,
                    valid_until: crate::now() + 86400,
                    serial: hive_crypto::new_serial(),
                };
                let chain = issue_badge(IssuerKey::Root(&root), badge).unwrap();
                id.install_chain(chain, &Default::default(), crate::now())
                    .unwrap();
                agent.set_identity(id);
                agent
            };

            let sender = make_agent("sender-01", Some(desk_url));
            let peer = make_agent("peer-01", None);
            let peer_ident = peer.identity().unwrap();
            let sender_enc_pub = sender.identity().unwrap().enc.public();

            // 2) Start the local mTLS fake peer HTTP server.
            let mode = Arc::new(Mutex::new(FakePeerMode::Typed403));
            let peer_calls = Arc::new(AtomicUsize::new(0));
            let peer_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let peer_port = peer_listener.local_addr().unwrap().port();
            let peer_tls = crate::tls::server_config(&peer_ident.key).unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(peer_tls);

            let mode_for_app = mode.clone();
            let calls_for_app = peer_calls.clone();
            let handler = move || {
                let mode = *mode_for_app.lock().unwrap();
                calls_for_app.fetch_add(1, Ordering::SeqCst);
                async move { fake_peer_response(mode) }
            };
            let peer_app = Router::new()
                .route("/peer/v1/letter", post(handler.clone()))
                .route("/peer/v1/put", post(handler.clone()))
                .route("/peer/v1/get", post(handler.clone()))
                .route("/peer/v1/exec", post(handler));
            let peer_task = tokio::spawn(async move {
                loop {
                    let Ok((tcp, _)) = peer_listener.accept().await else {
                        break;
                    };
                    let acceptor = acceptor.clone();
                    let app = peer_app.clone();
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let svc = TowerToHyperService::new(app);
                        let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                            .serve_connection_with_upgrades(TokioIo::new(tls), svc)
                            .await;
                    });
                }
            });

            // Grab a guaranteed-closed loopback port for connection failure cases.
            let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let closed_port = closed_listener.local_addr().unwrap().port();
            drop(closed_listener);

            let peer_entry = PeerEntry {
                device_id: peer_ident.device_id.clone(),
                name: peer_ident.name.clone(),
                pubkey: peer_ident.key.public(),
                enc_pubkey: Some(peer_ident.enc.public()),
                role: Role::A,
                manager: None,
                ipv4: Some("127.0.0.1/32".into()),
                peer_port,
                revoked: false,
            };

            // 3) Run the local fake front desk WS server.
            let desk_calls = Arc::new(AtomicUsize::new(0));
            let desk_calls_srv = desk_calls.clone();
            let welcome_dir = vec![peer_entry.clone()];
            let sender_id = sender.identity().unwrap().device_id.clone();
            let peer_ident_srv = peer_ident.clone();
            let desk_app = Router::new().route(
                "/api/v1/device/ws",
                get(move |ws: WebSocketUpgrade| {
                    let desk_calls = desk_calls_srv.clone();
                    let welcome_dir = welcome_dir.clone();
                    let sender_id = sender_id.clone();
                    let peer_ident = peer_ident_srv.clone();
                    async move {
                        ws.on_upgrade(move |socket| {
                            serve_fake_desk(
                                socket,
                                sender_id,
                                sender_enc_pub,
                                peer_ident,
                                welcome_dir,
                                desk_calls,
                            )
                        })
                    }
                }),
            );
            let desk_srv_task = tokio::spawn(async move {
                let _ = axum::serve(desk_listener, desk_app).await;
            });

            let desk_run_task = tokio::spawn(crate::desk::run(sender.clone()));
            tokio::time::timeout(Duration::from_secs(5), async {
                while !sender.desk.is_connected() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("agent should connect to fake desk");

            Self {
                _dir: dir,
                sender,
                peer_id: peer_ident.device_id,
                peer_entry,
                peer_port,
                closed_port,
                mode,
                peer_calls,
                desk_calls,
                tasks: vec![peer_task, desk_srv_task, desk_run_task],
            }
        }

        pub(crate) fn set_mode(&self, next: FakePeerMode) {
            *self.mode.lock().unwrap() = next;
            self.peer_calls.store(0, Ordering::SeqCst);
            self.desk_calls.store(0, Ordering::SeqCst);
            let mut entry = self.peer_entry.clone();
            entry.peer_port = match next {
                FakePeerMode::ConnectionFailed => self.closed_port,
                _ => self.peer_port,
            };
            self.sender.directory.set_desk(vec![entry]);
        }

        pub(crate) fn peer_calls(&self) -> usize {
            self.peer_calls.load(Ordering::SeqCst)
        }

        pub(crate) fn desk_calls(&self) -> usize {
            self.desk_calls.load(Ordering::SeqCst)
        }
    }

    fn fake_peer_response(mode: FakePeerMode) -> Response {
        match mode {
            FakePeerMode::Typed403 => (
                StatusCode::FORBIDDEN,
                axum::Json(ErrorBody {
                    code: ErrorCode::Forbidden,
                    message: "peer refused request".into(),
                }),
            )
                .into_response(),
            FakePeerMode::Typed503 => (
                StatusCode::SERVICE_UNAVAILABLE,
                axum::Json(ErrorBody {
                    code: ErrorCode::Unavailable,
                    message: "peer temporarily busy".into(),
                }),
            )
                .into_response(),
            FakePeerMode::Plain502 => (StatusCode::BAD_GATEWAY, "Bad Gateway").into_response(),
            FakePeerMode::ConnectionFailed => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }

    async fn serve_fake_desk(
        mut socket: WebSocket,
        sender_id: DeviceId,
        sender_enc_pub: hive_proto::keys::EncPublicKey,
        peer_ident: Identity,
        directory: Vec<PeerEntry>,
        desk_calls: Arc<AtomicUsize>,
    ) {
        let challenge = ServerFrame::Challenge {
            nonce: hive_crypto::new_nonce().to_string(),
            server_time: crate::now(),
            server_version: "test".into(),
        };
        if socket
            .send(AxumWsMsg::Text(
                serde_json::to_string(&challenge).unwrap().into(),
            ))
            .await
            .is_err()
        {
            return;
        }
        // Wait for Hello.
        while let Some(Ok(msg)) = socket.recv().await {
            if let AxumWsMsg::Text(t) = msg
                && matches!(
                    serde_json::from_str::<DeviceFrame>(&t),
                    Ok(DeviceFrame::Hello { .. })
                )
            {
                break;
            }
        }
        let welcome = ServerFrame::Welcome {
            device_id: sender_id,
            server_time: crate::now(),
            assignments: vec![],
            directory,
            revocations: vec![],
            restores: vec![],
        };
        if socket
            .send(AxumWsMsg::Text(
                serde_json::to_string(&welcome).unwrap().into(),
            ))
            .await
            .is_err()
        {
            return;
        }

        while let Some(Ok(msg)) = socket.recv().await {
            let AxumWsMsg::Text(t) = msg else { continue };
            let Ok(DeviceFrame::Send {
                client_ref, letter, ..
            }) = serde_json::from_str::<DeviceFrame>(&t)
            else {
                continue;
            };
            let env = letter.envelope.decode_unverified().unwrap();
            if env.to == Recipient::Server {
                // Background sync_pending on connect; reply cleanly without counting as peer relay.
                let reply = ServerFrame::DeskReply {
                    client_ref,
                    reply: DeskReply {
                        in_reply_to: env.id,
                        ok: true,
                        error: None,
                        result: serde_json::json!([]),
                    },
                };
                let _ = socket
                    .send(AxumWsMsg::Text(
                        serde_json::to_string(&reply).unwrap().into(),
                    ))
                    .await;
                continue;
            }

            desk_calls.fetch_add(1, Ordering::SeqCst);
            let letters = peer_ident.letters().unwrap();
            let (reply, body_b64) = match env.action {
                Action::FilesPut => {
                    let params: PutParams = serde_json::from_value(env.params).unwrap();
                    let res = PutResult {
                        path: format!("desk/{}", params.path),
                        size: params.size,
                        sha256: params.sha256,
                        partial: false,
                    };
                    (
                        letters.reply(
                            &env.from,
                            &env.id,
                            Ok(serde_json::to_value(res).unwrap()),
                            crate::now(),
                        ),
                        None,
                    )
                }
                Action::FilesGet => {
                    let sealed = hive_crypto::seal::seal(
                        &sender_enc_pub,
                        b"from-desk-get",
                        env.id.as_str().as_bytes(),
                    );
                    let encoded = STANDARD.encode(serde_json::to_vec(&sealed).unwrap());
                    (
                        letters.reply(&env.from, &env.id, Ok(serde_json::json!({})), crate::now()),
                        Some(encoded),
                    )
                }
                Action::ExecRun => {
                    let res = ExecResult {
                        exit_code: Some(0),
                        timed_out: false,
                        cancelled: false,
                        duration_ms: 15,
                        stdout: "from-desk-exec".into(),
                        stderr: String::new(),
                        truncated: false,
                        stdout_bytes: 14,
                        stderr_bytes: 0,
                        output_sha256: hive_crypto::sha256_hex(b"from-desk-exec"),
                    };
                    (
                        letters.reply(
                            &env.from,
                            &env.id,
                            Ok(serde_json::to_value(res).unwrap()),
                            crate::now(),
                        ),
                        None,
                    )
                }
                _ => (
                    letters.reply(
                        &env.from,
                        &env.id,
                        Ok(serde_json::json!({"via": "desk"})),
                        crate::now(),
                    ),
                    None,
                ),
            };
            let frame = ServerFrame::DeliverReply {
                client_ref,
                reply,
                body_b64,
            };
            let _ = socket
                .send(AxumWsMsg::Text(
                    serde_json::to_string(&frame).unwrap().into(),
                ))
                .await;
        }
    }
}
