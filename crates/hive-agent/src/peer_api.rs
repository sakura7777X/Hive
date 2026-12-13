//! The agent's API on the road (mutual TLS, raw public keys). Listens only on this
//! device's virtual addresses (TUN) or on 127.0.0.1 (no-TUN: EasyTier forwards road
//! traffic there, and the inbound whitelist only lets this port through — D-19).

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures::StreamExt;
use hive_proto::envelope::{Action, ErrorBody, ErrorCode, Letter};
use hive_proto::exec::ExecParams;
use hive_proto::files::{FileOp, GetParams, PutParams};
use hive_proto::keys::PublicKey;
use hive_proto::policy::Capability;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::service::TowerToHyperService;
use tokio_util::io::{ReaderStream, StreamReader};

use crate::agent::{Agent, BusyGuard};
use crate::dispatch::{self, Via, err};

/// The TLS client key of the current connection.
#[derive(Clone, Debug)]
pub struct PeerKey(pub PublicKey);

fn error_response(e: ErrorBody) -> Response {
    let status = match e.code {
        ErrorCode::NotFound => StatusCode::NOT_FOUND,
        ErrorCode::Forbidden
        | ErrorCode::NeedsGrant
        | ErrorCode::Revoked
        | ErrorCode::BadChain
        | ErrorCode::BadSignature => StatusCode::FORBIDDEN,
        ErrorCode::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        ErrorCode::QuotaExceeded => StatusCode::INSUFFICIENT_STORAGE,
        ErrorCode::Invalid | ErrorCode::Expired | ErrorCode::Replay | ErrorCode::WrongRecipient => {
            StatusCode::UNPROCESSABLE_ENTITY
        }
        ErrorCode::Unavailable | ErrorCode::Busy => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, axum::Json(e)).into_response()
}

pub fn router(agent: Arc<Agent>) -> Router {
    let r = Router::new()
        .route("/peer/v1/letter", post(letter))
        .route("/peer/v1/put", post(put))
        .route("/peer/v1/get", post(get))
        .route("/peer/v1/exec", post(exec));
    #[cfg(feature = "manage")]
    let r = r
        .route("/peer/v1/line/enroll", post(crate::lines::http_enroll))
        .route("/peer/v1/line/sync", post(crate::lines::http_sync));
    r.with_state(agent)
}

async fn letter(
    State(agent): State<Arc<Agent>>,
    Extension(key): Extension<PeerKey>,
    axum::Json(l): axum::Json<Letter>,
) -> Response {
    let out = dispatch::handle(&agent, l, Via::Road { tls_key: key.0 }, None).await;
    axum::Json(out.reply).into_response()
}

async fn put(
    State(agent): State<Arc<Agent>>,
    Extension(key): Extension<PeerKey>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let res = async {
        let raw = headers
            .get("hive-letter")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| err(ErrorCode::Invalid, "missing letter header"))?;
        let bytes = URL_SAFE_NO_PAD
            .decode(raw)
            .map_err(|_| err(ErrorCode::Invalid, "bad letter header"))?;
        let l: Letter =
            serde_json::from_slice(&bytes).map_err(|_| err(ErrorCode::Invalid, "bad letter"))?;
        let (opened, id, me) = dispatch::open(
            &agent,
            &l,
            &Via::Road {
                tls_key: key.0.clone(),
            },
        )?;
        if opened.envelope.action != Action::FilesPut {
            return Err(err(ErrorCode::Invalid, "expected files.put"));
        }
        let p: PutParams = serde_json::from_value(opened.envelope.params.clone())
            .map_err(|_| err(ErrorCode::Invalid, "bad parameters"))?;
        if opened
            .envelope
            .body_sha256
            .as_deref()
            .map(|h| h.to_ascii_lowercase())
            != Some(p.sha256.to_ascii_lowercase())
        {
            return Err(err(
                ErrorCode::Invalid,
                "body hash missing from the signed letter",
            ));
        }
        let caller = opened.sender.device_id().clone();
        let cap = dispatch::files_cap(&agent, &me, &p.folder, FileOp::Put, &caller, &p.path)?;
        let c = dispatch::check(&agent, opened, id, me, cap)?;
        let spec = agent
            .shelves
            .folder(&p.folder, c.me.role)
            .map_err(|e| err(e.code(), e.to_string()))?;
        let _busy = BusyGuard::new(&agent.busy.transfers);
        let stream = body
            .into_data_stream()
            .map(|r| r.map_err(std::io::Error::other));
        let reader = StreamReader::new(stream);
        let r = agent
            .shelves
            .put(
                &spec,
                &p.path,
                p.size,
                &p.sha256,
                &caller,
                reader,
                true,
                crate::now(),
            )
            .await
            .map_err(|e| err(e.code(), e.to_string()))?;
        dispatch::after_put(&agent, &c, &r, &p.folder);
        let b =
            c.id.letters()
                .ok_or_else(|| err(ErrorCode::Unavailable, "no badge"))?;
        Ok(b.reply(
            &caller,
            &c.opened.envelope.id,
            Ok(serde_json::to_value(&r).unwrap_or_default()),
            crate::now(),
        ))
    }
    .await;
    match res {
        Ok(reply) => axum::Json(reply).into_response(),
        Err(e) => error_response(e),
    }
}

async fn get(
    State(agent): State<Arc<Agent>>,
    Extension(key): Extension<PeerKey>,
    axum::Json(l): axum::Json<Letter>,
) -> Response {
    let res = async {
        let (opened, id, me) = dispatch::open(
            &agent,
            &l,
            &Via::Road {
                tls_key: key.0.clone(),
            },
        )?;
        if opened.envelope.action != Action::FilesGet {
            return Err(err(ErrorCode::Invalid, "expected files.get"));
        }
        let p: GetParams = serde_json::from_value(opened.envelope.params.clone())
            .map_err(|_| err(ErrorCode::Invalid, "bad parameters"))?;
        let caller = opened.sender.device_id().clone();
        let cap = dispatch::files_cap(&agent, &me, &p.folder, FileOp::Get, &caller, &p.path)?;
        let c = dispatch::check(&agent, opened, id, me, cap)?;
        let spec = agent
            .shelves
            .folder(&p.folder, c.me.role)
            .map_err(|e| err(e.code(), e.to_string()))?;
        let (file, size) = agent
            .shelves
            .open(&spec, &p.path, p.offset)
            .await
            .map_err(|e| err(e.code(), e.to_string()))?;
        agent.audit.record(
            hive_proto::audit::AuditKind::FileGet,
            Some(&caller),
            Some(&c.me.device_id),
            format!("get {}", p.path),
            serde_json::json!({ "size": size, "offset": p.offset }),
        );
        Ok((file, size, p.offset))
    }
    .await;
    match res {
        Ok((file, size, offset)) => {
            let stream = ReaderStream::new(file);
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/octet-stream")
                .header("content-length", size.saturating_sub(offset).to_string())
                .header("hive-file-size", size.to_string())
                .body(Body::from_stream(stream))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Err(e) => error_response(e),
    }
}

async fn exec(
    State(agent): State<Arc<Agent>>,
    Extension(key): Extension<PeerKey>,
    axum::Json(l): axum::Json<Letter>,
) -> Response {
    let checked = async {
        let (opened, id, me) = dispatch::open(
            &agent,
            &l,
            &Via::Road {
                tls_key: key.0.clone(),
            },
        )?;
        if opened.envelope.action != Action::ExecRun {
            return Err(err(ErrorCode::Invalid, "expected exec.run"));
        }
        let p: ExecParams = serde_json::from_value(opened.envelope.params.clone())
            .map_err(|_| err(ErrorCode::Invalid, "bad parameters"))?;
        let c = dispatch::check(&agent, opened, id, me, Capability::Exec)?;
        Ok((c, p))
    }
    .await;
    let (c, p) = match checked {
        Ok(x) => x,
        Err(e) => return error_response(e),
    };
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    tokio::spawn(async move {
        let _ = dispatch::run_exec(&agent, &c, &p, Some(tx)).await;
    });
    let stream = tokio_stream_from(rx).map(|ev| {
        let mut line = serde_json::to_vec(&ev).unwrap_or_default();
        line.push(b'\n');
        Ok::<_, std::io::Error>(bytes::Bytes::from(line))
    });
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/x-ndjson")
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn tokio_stream_from<T: Send + 'static>(
    mut rx: tokio::sync::mpsc::Receiver<T>,
) -> impl futures::Stream<Item = T> {
    futures::stream::poll_fn(move |cx| rx.poll_recv(cx))
}

#[tokio::test]
async fn direct_exec_stream_has_one_exit_on_startup_failure() {
    use hive_proto::Recipient;
    use hive_proto::exec::ExecEvent;

    let dir = tempfile::tempdir().unwrap();
    let [a, b] = crate::agent::test_pair(dir.path());
    let sender = a.identity().unwrap();
    let to = Recipient::Device(b.identity().unwrap().device_id);
    let missing = dir.path().join("missing-program");
    for params in [serde_json::json!({"argv":[missing]}), serde_json::json!({})] {
        let letter = sender.letters().unwrap().letter(
            to.clone(),
            Action::ExecRun,
            &params,
            crate::now(),
            60,
            None,
            None,
        );
        let response = exec(
            State(b.clone()),
            Extension(PeerKey(sender.key.public())),
            axum::Json(letter),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 8192)
            .await
            .unwrap();
        let events = serde_json::Deserializer::from_slice(&bytes)
            .into_iter::<ExecEvent>()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            matches!(&events[..], [ExecEvent::Exit { result }] if result.exit_code.is_none() && !result.stderr.is_empty())
        );
    }
}

/// Serve the peer API on `addr` until the listener fails.
pub async fn serve_on(agent: Arc<Agent>, addr: SocketAddr) -> anyhow::Result<()> {
    let id = agent
        .identity()
        .ok_or_else(|| anyhow::anyhow!("not set up"))?;
    let tls = crate::tls::server_config(&id.key)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(tls);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!("peer API listening on {addr}");
    let app = router(agent.clone());
    loop {
        let (tcp, _remote) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let Ok(Ok(tls)) =
                tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await
            else {
                return;
            };
            let Some(key) = crate::tls::peer_key(tls.get_ref().1) else {
                return;
            };
            let svc = TowerToHyperService::new(app.layer(axum::Extension(PeerKey(key))));
            let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(TokioIo::new(tls), svc)
                .await;
        });
    }
}

/// Keep listeners on every current road address (they appear when EasyTier brings the
/// adapter up, and change on rekey).
pub async fn keep_listening(agent: Arc<Agent>) {
    let mut running: HashSet<SocketAddr> = HashSet::new();
    let mut tasks: Vec<(SocketAddr, tokio::task::JoinHandle<()>)> = Vec::new();
    loop {
        if agent.identity().is_some_and(|i| i.is_ready()) {
            let wanted: HashSet<SocketAddr> = if agent.road.no_tun() {
                [SocketAddr::new(
                    IpAddr::from([127, 0, 0, 1]),
                    agent.cfg.peer_port,
                )]
                .into()
            } else {
                agent
                    .road
                    .my_ips()
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, agent.cfg.peer_port))
                    .collect()
            };
            tasks.retain(|(addr, h)| {
                let keep = wanted.contains(addr) && !h.is_finished();
                if !keep {
                    h.abort();
                    running.remove(addr);
                }
                keep
            });
            for addr in wanted {
                if running.insert(addr) {
                    let a = agent.clone();
                    let h = tokio::spawn(async move {
                        if let Err(e) = serve_on(a, addr).await {
                            tracing::debug!("peer API on {addr} not ready: {e}");
                        }
                    });
                    tasks.push((addr, h));
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}
