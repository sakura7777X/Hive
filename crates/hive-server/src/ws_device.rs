use crate::{
    enroll, heartbeat,
    http::Fault,
    mailbox, now, phone, revocation, rollout,
    roster::{self, Device},
    sse,
    state::{App, Channel, Ctx},
    ui_api::{self, Reader},
};
use anyhow::{Result, bail, ensure};
use axum::{
    extract::{
        State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::HeaderMap,
    response::Response,
};
use futures::{StreamExt, stream};
use hive_crypto::{rand::random_secret_b64, verify_raw};
use hive_proto::{
    PublicKey, Recipient, Role,
    audit::AuditKind,
    badge::{BadgeBody, HolderKind},
    envelope::{Action, DeskReply, ErrorCode},
    limits::{DESK_FRAME_MAX, DESK_JSON_MAX},
    ws::{DeviceFrame as D, ServerFrame as S, ws_auth_message},
};
use std::{net::IpAddr, time::Duration};
use tokio::{
    sync::mpsc,
    time::{Instant, interval_at, sleep, timeout},
};

pub async fn upgrade(State(app): State<App>, headers: HeaderMap, ws: WebSocketUpgrade) -> Response {
    let peer_ip = crate::http::ip(&headers);
    ws.max_frame_size(DESK_FRAME_MAX)
        .max_message_size(DESK_FRAME_MAX)
        .on_upgrade(move |socket| async move {
            let _ = run(app, socket, peer_ip).await;
        })
}
/// A relayed file travels in one frame of up to 90 MB. Agents hang up after hearing nothing
/// for 70 s, and they hear nothing until the whole frame is there.
fn patience(bytes: usize) -> Duration {
    Duration::from_secs(if bytes > 256 * 1024 { 60 } else { 10 })
}
async fn write(socket: &mut WebSocket, frame: S) -> Result<()> {
    let text = serde_json::to_string(&frame)?;
    timeout(
        patience(text.len()),
        socket.send(Message::Text(text.into())),
    )
    .await??;
    Ok(())
}

fn parse(text: &str) -> Option<D> {
    let frame = serde_json::from_str(text).ok()?;
    let bytes = match &frame {
        D::Send { body_b64, .. } | D::Reply { body_b64, .. } => {
            body_b64.as_ref().map_or(0, String::len)
        }
        _ => 0,
    };
    (text.len() <= DESK_JSON_MAX + bytes).then_some(frame)
}
async fn handshake(
    app: &App,
    socket: &mut WebSocket,
    tx: Channel,
    peer_ip: IpAddr,
) -> Result<BadgeBody> {
    let nonce = random_secret_b64();
    let challenge = S::Challenge {
        nonce: nonce.clone(),
        server_time: now(),
        server_version: env!("CARGO_PKG_VERSION").into(),
    };
    write(socket, challenge).await?;
    let Some(Ok(Message::Text(text))) = socket.recv().await else {
        bail!("hello required")
    };
    ensure!(text.len() < 65536);
    let D::Hello {
        chain,
        sig,
        agent_version,
        rollback_order,
        platform,
        hostname,
        peer_port,
    } = serde_json::from_str(&text)?
    else {
        bail!("hello required")
    };
    let proof = chain.clone();
    let b = app
        .provision(
            false,
            move |ctx| {
                let v = ctx.app.verify(&proof)?;
                ensure!(
                    v.leaf.holder == HolderKind::Agent
                        && v.role() != Role::C
                        && matches!(v.pubkey(), PublicKey::Ed25519(_))
                );
                verify_raw(v.pubkey(), &ws_auth_message(&nonce, v.device_id()), &sig)?;
                Ok(v.leaf)
            },
            move |ctx, b, card| {
                let id = &b.device_id;
                let mut d = Device::register(ctx, b.clone(), chain.clone())?;
                d.assign(ctx, card)?;
                rollout::report_version(ctx, &mut d, &agent_version, rollback_order.as_ref())?;
                d.hostname = Some(hostname);
                d.peer_port = peer_port.filter(|p| *p != 0);
                d.platform = platform;
                d.since = Some(now());
                d.save(ctx)?;
                roster::changed(ctx)?;
                let set = ctx.app.revocations.lock().unwrap();
                let welcome = S::Welcome {
                    device_id: id.clone(),
                    server_time: now(),
                    assignments: d.assignments(),
                    directory: roster::directory_for(ctx.db, &d)?,
                    revocations: set.notices().to_vec(),
                    restores: set.restores().to_vec(),
                };
                drop(set);
                let key = id.clone();
                ctx.after(move |s| {
                    if tx.try_send(welcome).is_ok()
                        && s.live.lock().unwrap().insert(key.clone(), tx).is_some()
                    {
                        mailbox::cancel(s, &key);
                    }
                });
                if d.chain != chain {
                    ctx.send(id, S::BadgeRenewed { chain: d.chain });
                }
                if b.role == Role::A {
                    enroll::push(ctx, id)?;
                }
                mailbox::pending(ctx, id)?;
                rollout::tick(ctx, Some(id))?;
                ctx.audit(AuditKind::Reconnect, Some(id), None, "Device connected")?;
                Ok(b)
            },
        )
        .await?;
    crate::geo::update_device(app, &b.device_id, b.role, peer_ip).await;
    Ok(b)
}
async fn run(app: App, mut socket: WebSocket, peer_ip: IpAddr) -> Result<()> {
    let (tx, mut rx) = mpsc::channel(256);
    let weak = tx.downgrade();
    let b = timeout(
        Duration::from_secs(10),
        handshake(&app, &mut socket, tx, peer_ip),
    )
    .await??;
    let id = &b.device_id;
    let mut ping = interval_at(
        Instant::now() + Duration::from_secs(25),
        Duration::from_secs(25),
    );
    let silence = sleep(Duration::from_secs(60));
    tokio::pin!(silence);
    let mut events = stream::pending().boxed();
    loop {
        let packet = tokio::select! {
            _ = &mut silence => break,
            event = events.next() => event.map(|event| S::UiEvent { event }),
            _ = ping.tick() => Some(S::Ping { at: now() }),
            packet = rx.recv() => packet,
            frame = socket.recv() => {
                let Some(Ok(msg)) = frame else { break };
                let Some(tx) = weak.upgrade() else { break };
                if app.current(id, &tx).is_err() { break }
                silence.as_mut().reset(Instant::now() + Duration::from_secs(60));
                let frame = match msg {
                    Message::Text(text) => parse(&text),
                    Message::Ping(_) | Message::Pong(_) => continue,
                    _ => break,
                };
                let Some(frame) = frame else { break };
                if let D::UiSubscribe { on } = frame {
                    events = if on {
                        sse::feed(app.clone(), Reader::Device(id.clone()))
                    } else {
                        stream::pending().boxed()
                    };
                    continue;
                }
                let Err(err) = dispatch(&app, &b, &tx, frame).await else { continue };
                let body = Fault::from(err).body();
                Some(S::Error { code: body.code, message: body.message })
            }
        };
        let Some(mut packet) = packet else { break };
        let Some(tx) = weak.upgrade() else { break };
        if app.current(id, &tx).is_err() {
            break;
        }
        match mailbox::prepare(&app, &mut packet) {
            Ok(true) => (),
            Ok(false) => continue,
            Err(_) => break,
        }
        let file = match &packet {
            S::Deliver {
                relay_id,
                body_b64: Some(_),
                ..
            } => Some(*relay_id),
            _ => None,
        };
        if write(&mut socket, packet).await.is_err() {
            if let Some(relay_id) = file {
                mailbox::undelivered(&app, relay_id).await?;
            }
            break;
        }
        // While we were busy sending, we were not listening either.
        silence
            .as_mut()
            .reset(Instant::now() + Duration::from_secs(60));
    }
    let Some(tx) = weak.upgrade() else {
        return Ok(());
    };
    let id = id.clone();
    app.tx(move |ctx| {
        if ctx.app.current(&id, &tx).is_ok() {
            ctx.app.live.lock().unwrap().remove(&id);
            mailbox::cancel(ctx.app, &id);
            ctx.audit(
                AuditKind::Disconnect,
                Some(&id),
                None,
                "Device disconnected",
            )?;
        }
        Ok(())
    })
    .await
}
/// The sender of a frame, if this is still its connection and its badge still counts.
fn connected(ctx: &Ctx, b: &BadgeBody, tx: &Channel) -> Result<Device> {
    ctx.app.current(&b.device_id, tx)?;
    let d = Device::load(ctx.db, &b.device_id)?;
    d.matches(b)?;
    ctx.app.verify(&d.chain)?;
    Ok(d)
}
async fn dispatch(app: &App, b: &BadgeBody, tx: &Channel, frame: D) -> Result<()> {
    let id = b.device_id.clone();
    let tx = tx.clone();
    let err_ref = match &frame {
        D::Send {
            client_ref, letter, ..
        } => letter
            .envelope
            .decode_unverified()
            .ok()
            .filter(|e| {
                e.action == Action::ExecRun
                    || matches!(e.to, Recipient::Server | Recipient::Broadcast)
            })
            .map(|e| (*client_ref, e.id)),
        _ => None,
    };
    let sender = b.clone();
    let result = match frame {
        D::UiQuery { query_ref, path } => {
            let answer = ui_api::query(app, id, query_ref, path).await;
            tx.try_send(answer).map_err(|_| Fault(ErrorCode::Busy))?;
            Ok(())
        }
        D::IssueBadge { invite_id, chain } => {
            enroll::issue(app, sender, tx, invite_id, chain, false).await
        }
        D::IssueWebBadge { invite_id, chain } => {
            enroll::issue(app, sender, tx, invite_id, chain, true).await
        }
        D::Send {
            letter,
            client_ref,
            body_b64: None,
        } if phone::needs_card(&letter) => {
            let answer = phone::answer(app, move |ctx| {
                connected(ctx, &sender, &tx)?;
                mailbox::open(ctx, &sender, &letter)
            });
            answer.await.map(|reply| {
                app.send(&b.device_id, S::DeskReply { client_ref, reply });
            })
        }
        _ => {
            app.tx(move |ctx| {
                let d = connected(ctx, &sender, &tx)?;
                match frame {
                    D::Heartbeat { hb } => heartbeat::store(ctx, d, hb),
                    D::RelayHeartbeat { hb, chain } => heartbeat::relay(ctx, &sender, chain, hb),
                    D::Send {
                        letter,
                        client_ref,
                        body_b64,
                    } => mailbox::send(ctx, &sender, client_ref, letter, body_b64),
                    D::Reply {
                        relay_id,
                        reply,
                        body_b64,
                    } => mailbox::answer(ctx, &sender, relay_id, Some(reply), body_b64),
                    D::Ack { relay_id } => mailbox::answer(ctx, &sender, relay_id, None, None),
                    D::RejectEnrollment { invite_id, .. } => {
                        enroll::reject(ctx, &sender, invite_id)
                    }
                    D::RenewBadge { chain } => enroll::renew(ctx, &sender, chain),
                    D::PublishRevocation { notice } => revocation::publish(ctx, notice, false),
                    D::PublishRestore { restore } => revocation::restore(ctx, restore),
                    D::ReportCLines { lines } => {
                        let reported = roster::report(ctx, &sender, lines)?;
                        // A C named in a rollout while its line was unknown here, or while
                        // the B could not read it, is handed over again now that the B
                        // reports it (review M-04). Handing over twice changes nothing on
                        // the B.
                        rollout::lines_reported(ctx, &id, &reported)
                    }
                    D::AssignmentApplied { id: net, revision } => {
                        roster::applied(ctx, &id, net, revision)
                    }
                    D::Pong { .. } => Ok(()),
                    _ => bail!(Fault(ErrorCode::Invalid)),
                }
            })
            .await
        }
    };
    if let (Some((client_ref, in_reply_to)), Err(err)) = (err_ref, &result) {
        let error = err
            .downcast_ref::<Fault>()
            .copied()
            .unwrap_or(Fault(ErrorCode::Forbidden))
            .body();
        let reply = DeskReply {
            in_reply_to,
            ok: false,
            error: Some(error),
            result: serde_json::Value::Null,
        };
        app.send(&b.device_id, S::DeskReply { client_ref, reply });
        return Ok(());
    }
    result
}
