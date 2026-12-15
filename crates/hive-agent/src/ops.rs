//! Things the local owner (desktop app, `hive` CLI) asks this agent to do on other devices.
//! Each operation picks the road when it is up and falls back to the desk.

use std::sync::Arc;
use std::time::Duration;

use hive_proto::envelope::{Action, MetaSetParams};
use hive_proto::exec::{ExecEvent, ExecParams, ExecResult, ProcessInfo, PsParams};
use hive_proto::files::{
    DeleteParams, FileOp, Folder, GetParams, ListParams, PutParams, PutResult, SealedFile,
};
use hive_proto::ids::{DeviceId, Recipient};
use hive_proto::limits::{RELAY_FILE_MAX, RELAY_SEALED_MAX};
use hive_proto::policy::{Capability, files_capability};
use hive_proto::ui::FileListing;
use sha2::{Digest, Sha256};

use crate::agent::{Agent, BusyGuard};
use crate::desk::DeskAnswer;
use crate::outgoing::{self, Target, build, grant_for, into_result};
use crate::peer_client::PeerClient;

fn file_cap(me: &DeviceId, folder: &Folder, op: FileOp) -> Capability {
    files_capability(folder, op, me, true)
}

fn my_id(agent: &Agent) -> anyhow::Result<DeviceId> {
    Ok(agent.me()?.0.device_id)
}

/// Send a simple letter and return the result value.
pub async fn simple(
    agent: &Arc<Agent>,
    to: &DeviceId,
    action: Action,
    params: serde_json::Value,
    cap: Option<Capability>,
) -> anyhow::Result<serde_json::Value> {
    let t = outgoing::target(agent, to)?;
    let grant = cap.and_then(|c| grant_for(agent, to, c));
    let letter = build(
        agent,
        Recipient::Device(to.clone()),
        action,
        &params,
        120,
        grant,
        None,
    )?;
    into_result(outgoing::send(agent, &t, letter).await?)
}

/// This device's own status: the answer a `status.get` letter gets.
pub async fn own_status(agent: &Agent) -> serde_json::Value {
    let metrics = agent
        .last_metrics
        .lock()
        .ok()
        .and_then(|m| m.clone())
        .unwrap_or_default();
    serde_json::to_value(agent.heartbeat(metrics).await).unwrap_or_default()
}

/// Maximum number of processes returned for a single `ps` query.
pub(crate) const PS_LIMIT_MAX: u32 = 500;

pub(crate) fn clamp_ps_limit(limit: Option<u32>) -> usize {
    limit.unwrap_or(50).min(PS_LIMIT_MAX) as usize
}

/// This device's own process list: the answer a `ps.list` letter gets.
pub async fn own_processes(limit: Option<u32>) -> anyhow::Result<Vec<ProcessInfo>> {
    let limit = clamp_ps_limit(limit);
    Ok(tokio::task::spawn_blocking(move || crate::exec::process_list(limit)).await?)
}

pub async fn ps(
    agent: &Arc<Agent>,
    to: &DeviceId,
    limit: Option<u32>,
) -> anyhow::Result<Vec<ProcessInfo>> {
    // Our own device needs no letter: a letter to ourselves is refused for lack of a grant
    // from ourselves (`hive ps me` answered 403 on the real network).
    if to == &my_id(agent)? {
        return own_processes(limit).await;
    }
    let v = simple(
        agent,
        to,
        Action::PsList,
        serde_json::to_value(PsParams { limit })?,
        Some(Capability::View),
    )
    .await?;
    Ok(serde_json::from_value(v)?)
}

pub async fn status(agent: &Arc<Agent>, to: &DeviceId) -> anyhow::Result<serde_json::Value> {
    if to == &my_id(agent)? {
        return Ok(own_status(agent).await);
    }
    simple(
        agent,
        to,
        Action::StatusGet,
        serde_json::json!({}),
        Some(Capability::View),
    )
    .await
}

pub async fn list(
    agent: &Arc<Agent>,
    to: &DeviceId,
    folder: Folder,
    path: String,
) -> anyhow::Result<FileListing> {
    let me = my_id(agent)?;
    if to == &me {
        let role = agent.me()?.1.role;
        let spec = agent.shelves.folder(&folder, role)?;
        let entries = agent.shelves.list(&spec, &path, &me)?;
        return Ok(FileListing {
            device: me,
            entries,
            quota: None,
        });
    }
    let cap = file_cap(&me, &folder, FileOp::List);
    let v = simple(
        agent,
        to,
        Action::FilesList,
        serde_json::to_value(ListParams { folder, path })?,
        Some(cap),
    )
    .await?;
    Ok(serde_json::from_value(v)?)
}

pub async fn delete(
    agent: &Arc<Agent>,
    to: &DeviceId,
    folder: Folder,
    path: String,
) -> anyhow::Result<()> {
    let me = my_id(agent)?;
    if to == &me {
        let role = agent.me()?.1.role;
        let spec = agent.shelves.folder(&folder, role)?;
        agent.shelves.delete(&spec, &path, &me, true)?;
        return Ok(());
    }
    let cap = file_cap(&me, &folder, FileOp::Delete);
    simple(
        agent,
        to,
        Action::FilesDelete,
        serde_json::to_value(DeleteParams { folder, path })?,
        Some(cap),
    )
    .await?;
    Ok(())
}

/// Upload bytes to `to` (road streams any size; the desk carries ≤ 50 MB sealed).
pub async fn put(
    agent: &Arc<Agent>,
    to: &DeviceId,
    folder: Folder,
    path: String,
    data: Vec<u8>,
) -> anyhow::Result<PutResult> {
    let busy = agent.busy.transfer().await;
    put_during(agent, to, folder, path, data, &busy).await
}

pub(crate) async fn put_during(
    agent: &Arc<Agent>,
    to: &DeviceId,
    folder: Folder,
    path: String,
    data: Vec<u8>,
    _busy: &BusyGuard,
) -> anyhow::Result<PutResult> {
    let me = my_id(agent)?;
    let sha = hex::encode(Sha256::digest(&data));
    if to == &me {
        let role = agent.me()?.1.role;
        let spec = agent.shelves.folder(&folder, role)?;
        return Ok(agent
            .shelves
            .put(
                &spec,
                &path,
                data.len() as u64,
                &sha,
                &me,
                data.as_slice(),
                false,
                crate::now(),
            )
            .await?);
    }
    let t: Target = outgoing::target(agent, to)?;
    let cap = file_cap(&me, &folder, FileOp::Put);
    let params = PutParams {
        folder,
        path,
        size: data.len() as u64,
        sha256: sha.clone(),
        upload_id: None,
        offset: 0,
    };
    let grant = grant_for(agent, to, cap);
    let letter = build(
        agent,
        Recipient::Device(to.clone()),
        Action::FilesPut,
        &params,
        600,
        grant,
        Some(sha),
    )?;
    let letter_id = letter.envelope.decode_unverified()?.id;
    if let (Some(ip), Some(pc)) = (t.ip.filter(|_| !agent.road.is_stopped()), agent.peers()) {
        match pc
            .put(ip, t.port, &letter, reqwest::Body::from(data.clone()))
            .await
        {
            Ok(r) => {
                let v = into_result(hive_crypto::verify_reply(&r, &t.pubkey, &letter_id)?)?;
                return Ok(serde_json::from_value(v)?);
            }
            Err(e) if PeerClient::answered(&e) => return Err(e),
            Err(e) => tracing::info!("road upload to {to} failed ({e}); using the front desk"),
        }
    }
    if data.len() as u64 > RELAY_FILE_MAX {
        // Its own code, so that the caller hears "too large" and not "could not reach it".
        return Err(hive_proto::envelope::ErrorBody {
            code: hive_proto::envelope::ErrorCode::TooLarge,
            message: "file too large for the front desk while the road is down".into(),
        }
        .into());
    }
    let enc = agent
        .directory
        .get(to)
        .and_then(|p| p.enc_pubkey)
        .ok_or_else(|| anyhow::anyhow!("no encryption key known for {to}"))?;
    let sealed = hive_crypto::seal::seal(&enc, &data, letter_id.as_str().as_bytes());
    let body = serde_json::to_vec(&sealed)?;
    match agent
        .desk
        .letter(letter, Some(body), Duration::from_secs(120))
        .await?
    {
        DeskAnswer::Reply { reply, .. } => {
            let v = into_result(hive_crypto::verify_reply(&reply, &t.pubkey, &letter_id)?)?;
            Ok(serde_json::from_value(v)?)
        }
        DeskAnswer::Desk(d) => anyhow::bail!(
            "front desk: {}",
            d.error.map(|e| e.message).unwrap_or_default()
        ),
    }
}

/// Download a file from `to`.
pub async fn get(
    agent: &Arc<Agent>,
    to: &DeviceId,
    folder: Folder,
    path: String,
) -> anyhow::Result<Vec<u8>> {
    let busy = agent.busy.transfer().await;
    get_during(agent, to, folder, path, &busy).await
}

pub(crate) async fn get_during(
    agent: &Arc<Agent>,
    to: &DeviceId,
    folder: Folder,
    path: String,
    _busy: &BusyGuard,
) -> anyhow::Result<Vec<u8>> {
    let me = my_id(agent)?;
    if to == &me {
        let role = agent.me()?.1.role;
        let spec = agent.shelves.folder(&folder, role)?;
        let (mut f, _) = agent.shelves.open(&spec, &path, 0).await?;
        let mut v = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut f, &mut v).await?;
        return Ok(v);
    }
    let t = outgoing::target(agent, to)?;
    let cap = file_cap(&me, &folder, FileOp::Get);
    let grant = grant_for(agent, to, cap);
    let letter = build(
        agent,
        Recipient::Device(to.clone()),
        Action::FilesGet,
        &GetParams {
            folder,
            path,
            offset: 0,
        },
        600,
        grant,
        None,
    )?;
    let letter_id = letter.envelope.decode_unverified()?.id;
    if let (Some(ip), Some(pc)) = (t.ip.filter(|_| !agent.road.is_stopped()), agent.peers()) {
        match pc.get(ip, t.port, &letter).await {
            Ok(resp) => return Ok(resp.bytes().await?.to_vec()),
            Err(e) if PeerClient::answered(&e) => return Err(e),
            Err(e) => tracing::info!("road download from {to} failed ({e}); using the front desk"),
        }
    }
    match agent
        .desk
        .letter(letter, None, Duration::from_secs(120))
        .await?
    {
        DeskAnswer::Reply { reply, body } => {
            into_result(hive_crypto::verify_reply(&reply, &t.pubkey, &letter_id)?)?;
            let raw = body.ok_or_else(|| anyhow::anyhow!("no file in the answer"))?;
            anyhow::ensure!(raw.len() <= RELAY_SEALED_MAX, "oversized relay payload");
            let sealed: SealedFile = serde_json::from_slice(&raw)?;
            let id = agent
                .identity()
                .ok_or_else(|| anyhow::anyhow!("not set up"))?;
            let data = hive_crypto::seal::open(&id.enc, &sealed, letter_id.as_str().as_bytes())?;
            anyhow::ensure!(data.len() as u64 <= RELAY_FILE_MAX, "oversized relay file");
            Ok(data)
        }
        DeskAnswer::Desk(d) => anyhow::bail!(
            "front desk: {}",
            d.error.map(|e| e.message).unwrap_or_default()
        ),
    }
}

/// Run a command on `to`, streaming output to `on_event` (road) or returning at the end (desk).
pub async fn exec(
    agent: &Arc<Agent>,
    to: &DeviceId,
    params: ExecParams,
    mut on_event: impl FnMut(ExecEvent) + Send,
) -> anyhow::Result<ExecResult> {
    let _busy = agent.busy.exec().await;
    let t = outgoing::target(agent, to)?;
    let grant = grant_for(agent, to, Capability::Exec);
    let ttl = params
        .timeout_secs
        .map(|s| {
            s.saturating_add(60)
                .min(hive_proto::limits::ENVELOPE_MAX_TTL_SECS as u64) as i64
        })
        .unwrap_or(120);
    let letter = build(
        agent,
        Recipient::Device(to.clone()),
        Action::ExecRun,
        &params,
        ttl,
        grant,
        None,
    )?;
    if let (Some(ip), Some(pc)) = (t.ip.filter(|_| !agent.road.is_stopped()), agent.peers()) {
        let mut result = None;
        let res = pc
            .exec(ip, t.port, &letter, |ev| {
                if let ExecEvent::Exit { result: r } = &ev {
                    result = Some(r.clone());
                }
                on_event(ev);
            })
            .await;
        match (res, result) {
            (_, Some(r)) => return Ok(r),
            (Ok(()), None) => anyhow::bail!("the command ended without a result"),
            (Err(e), _) if PeerClient::answered(&e) => return Err(e),
            (Err(e), _) => tracing::info!("road exec on {to} failed ({e}); using the front desk"),
        }
    }
    let v = into_result(outgoing::relay_exec(agent, &t, letter, &params).await?)?;
    let r: ExecResult = serde_json::from_value(v)?;
    on_event(ExecEvent::Exit { result: r.clone() });
    Ok(r)
}

/// Edit a device card (name, note, avatar) at the desk.
pub async fn meta(agent: &Arc<Agent>, p: MetaSetParams) -> anyhow::Result<serde_json::Value> {
    let d = outgoing::to_desk(agent, Action::MetaSet, &p).await?;
    if d.ok {
        Ok(d.result)
    } else {
        anyhow::bail!(d.error.map(|e| e.message).unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer_client::fallback_test_harness::{FakePeerMode, FallbackHarness};
    use hive_proto::envelope::{ErrorBody, ErrorCode};

    #[tokio::test]
    async fn put_does_not_fallback_on_typed_peer_error_and_falls_back_otherwise() {
        let h = FallbackHarness::new().await;
        let payload = b"upload-bytes".to_vec();

        // Typed 403 -> final answer, 0 desk calls.
        h.set_mode(FakePeerMode::Typed403);
        let err = put(
            &h.sender,
            &h.peer_id,
            Folder::Public,
            "note.txt".into(),
            payload.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            err.downcast_ref::<ErrorBody>()
                .expect("typed error expected")
                .code,
            ErrorCode::Forbidden
        );
        assert_eq!(h.peer_calls(), 1);
        assert_eq!(h.desk_calls(), 0);

        // Typed 503 -> final answer, 0 desk calls.
        h.set_mode(FakePeerMode::Typed503);
        let err = put(
            &h.sender,
            &h.peer_id,
            Folder::Public,
            "note.txt".into(),
            payload.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            err.downcast_ref::<ErrorBody>()
                .expect("typed error expected")
                .code,
            ErrorCode::Unavailable
        );
        assert_eq!(h.peer_calls(), 1);
        assert_eq!(h.desk_calls(), 0);

        // Plain-text 502 -> falls back to desk once.
        h.set_mode(FakePeerMode::Plain502);
        let res = put(
            &h.sender,
            &h.peer_id,
            Folder::Public,
            "note.txt".into(),
            payload.clone(),
        )
        .await
        .unwrap();
        assert_eq!(res.path, "desk/note.txt");
        assert_eq!(res.size, payload.len() as u64);
        assert_eq!(h.peer_calls(), 1);
        assert_eq!(h.desk_calls(), 1);

        // Connection failure -> falls back to desk once.
        h.set_mode(FakePeerMode::ConnectionFailed);
        let res = put(
            &h.sender,
            &h.peer_id,
            Folder::Public,
            "note.txt".into(),
            payload.clone(),
        )
        .await
        .unwrap();
        assert_eq!(res.path, "desk/note.txt");
        assert_eq!(res.size, payload.len() as u64);
        assert_eq!(h.peer_calls(), 0);
        assert_eq!(h.desk_calls(), 1);
    }

    #[tokio::test]
    async fn get_does_not_fallback_on_typed_peer_error_and_falls_back_otherwise() {
        let h = FallbackHarness::new().await;

        // Typed 403 -> final answer, 0 desk calls.
        h.set_mode(FakePeerMode::Typed403);
        let err = get(&h.sender, &h.peer_id, Folder::Public, "doc.txt".into())
            .await
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<ErrorBody>()
                .expect("typed error expected")
                .code,
            ErrorCode::Forbidden
        );
        assert_eq!(h.peer_calls(), 1);
        assert_eq!(h.desk_calls(), 0);

        // Typed 503 -> final answer, 0 desk calls.
        h.set_mode(FakePeerMode::Typed503);
        let err = get(&h.sender, &h.peer_id, Folder::Public, "doc.txt".into())
            .await
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<ErrorBody>()
                .expect("typed error expected")
                .code,
            ErrorCode::Unavailable
        );
        assert_eq!(h.peer_calls(), 1);
        assert_eq!(h.desk_calls(), 0);

        // Plain-text 502 -> falls back to desk once and unseals returned bytes.
        h.set_mode(FakePeerMode::Plain502);
        let bytes = get(&h.sender, &h.peer_id, Folder::Public, "doc.txt".into())
            .await
            .unwrap();
        assert_eq!(bytes, b"from-desk-get");
        assert_eq!(h.peer_calls(), 1);
        assert_eq!(h.desk_calls(), 1);

        // Connection failure -> falls back to desk once and unseals returned bytes.
        h.set_mode(FakePeerMode::ConnectionFailed);
        let bytes = get(&h.sender, &h.peer_id, Folder::Public, "doc.txt".into())
            .await
            .unwrap();
        assert_eq!(bytes, b"from-desk-get");
        assert_eq!(h.peer_calls(), 0);
        assert_eq!(h.desk_calls(), 1);
    }

    #[tokio::test]
    async fn exec_does_not_fallback_on_typed_peer_error_and_falls_back_otherwise() {
        let h = FallbackHarness::new().await;
        let params = || -> ExecParams {
            serde_json::from_value(serde_json::json!({"argv": ["echo", "hi"]})).unwrap()
        };

        // Typed 403 -> final answer, 0 desk calls, no exit event.
        h.set_mode(FakePeerMode::Typed403);
        let mut events = 0;
        let err = exec(&h.sender, &h.peer_id, params(), |_| events += 1)
            .await
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<ErrorBody>()
                .expect("typed error expected")
                .code,
            ErrorCode::Forbidden
        );
        assert_eq!(events, 0);
        assert_eq!(h.peer_calls(), 1);
        assert_eq!(h.desk_calls(), 0);

        // Typed 503 -> final answer, 0 desk calls, no exit event.
        h.set_mode(FakePeerMode::Typed503);
        let mut events = 0;
        let err = exec(&h.sender, &h.peer_id, params(), |_| events += 1)
            .await
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<ErrorBody>()
                .expect("typed error expected")
                .code,
            ErrorCode::Unavailable
        );
        assert_eq!(events, 0);
        assert_eq!(h.peer_calls(), 1);
        assert_eq!(h.desk_calls(), 0);

        // Plain-text 502 -> falls back to desk once and returns ExecResult.
        h.set_mode(FakePeerMode::Plain502);
        let mut exits = 0;
        let res = exec(&h.sender, &h.peer_id, params(), |ev| {
            if matches!(ev, ExecEvent::Exit { .. }) {
                exits += 1;
            }
        })
        .await
        .unwrap();
        assert_eq!(res.exit_code, Some(0));
        assert_eq!(res.stdout, "from-desk-exec");
        assert_eq!(exits, 1);
        assert_eq!(h.peer_calls(), 1);
        assert_eq!(h.desk_calls(), 1);

        // Connection failure -> falls back to desk once and returns ExecResult.
        h.set_mode(FakePeerMode::ConnectionFailed);
        let mut exits = 0;
        let res = exec(&h.sender, &h.peer_id, params(), |ev| {
            if matches!(ev, ExecEvent::Exit { .. }) {
                exits += 1;
            }
        })
        .await
        .unwrap();
        assert_eq!(res.exit_code, Some(0));
        assert_eq!(res.stdout, "from-desk-exec");
        assert_eq!(exits, 1);
        assert_eq!(h.peer_calls(), 0);
        assert_eq!(h.desk_calls(), 1);
    }
}
