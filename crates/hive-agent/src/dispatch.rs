//! Every incoming letter goes through here, whichever way it arrived (road or desk).
//! One place opens letters, applies the policy table and grants, does the work, writes
//! the audit log and signs the reply (铁律 2 and 4).

use std::sync::Arc;

use hive_crypto::{AuthzPath, Me, OpenedLetter, authorize, open_letter};
use hive_proto::audit::AuditKind;
use hive_proto::badge::{BadgeBody, HolderKind};
use hive_proto::envelope::{Action, ErrorBody, ErrorCode, Letter, Reply};
use hive_proto::exec::{ExecCancelParams, ExecParams, PsParams};
use hive_proto::files::{
    DeleteParams, FileOp, Folder, GetParams, ListParams, PutParams, SealedFile,
};
use hive_proto::keys::PublicKey;
use hive_proto::limits::{RELAY_FILE_MAX, RELAY_SEALED_MAX};
use hive_proto::policy::{Capability, files_capability, may_delete_entry};
use hive_proto::signed::Signed;
use serde::de::DeserializeOwned;

use crate::agent::Agent;
use crate::identity::Identity;

/// How a letter arrived.
#[derive(Clone, Debug)]
pub enum Via {
    /// Directly over the road; the TLS client key must equal the sender's badge key.
    Road { tls_key: PublicKey },
    /// Relayed by the front desk.
    Desk,
}

pub struct Outcome {
    pub reply: Signed<Reply>,
    /// Bytes for the caller (a relayed `files.get`).
    pub body: Option<Vec<u8>>,
}

/// The HTTP status for a typed error (peer API and local API answer alike).
pub fn http_status(code: ErrorCode) -> axum::http::StatusCode {
    use axum::http::StatusCode as S;
    match code {
        ErrorCode::NotFound => S::NOT_FOUND,
        ErrorCode::Forbidden
        | ErrorCode::NeedsGrant
        | ErrorCode::Revoked
        | ErrorCode::BadChain
        | ErrorCode::BadSignature
        | ErrorCode::Banned => S::FORBIDDEN,
        ErrorCode::TooLarge => S::PAYLOAD_TOO_LARGE,
        ErrorCode::QuotaExceeded => S::INSUFFICIENT_STORAGE,
        ErrorCode::Invalid | ErrorCode::Expired | ErrorCode::Replay | ErrorCode::WrongRecipient => {
            S::UNPROCESSABLE_ENTITY
        }
        ErrorCode::Conflict => S::CONFLICT,
        ErrorCode::RateLimited => S::TOO_MANY_REQUESTS,
        ErrorCode::Timeout => S::GATEWAY_TIMEOUT,
        ErrorCode::Unavailable | ErrorCode::Busy => S::SERVICE_UNAVAILABLE,
        ErrorCode::Internal => S::INTERNAL_SERVER_ERROR,
    }
}

pub fn err(code: ErrorCode, message: impl Into<String>) -> ErrorBody {
    ErrorBody {
        code,
        message: message.into(),
    }
}

fn params<T: DeserializeOwned>(v: &serde_json::Value) -> Result<T, ErrorBody> {
    serde_json::from_value(v.clone())
        .map_err(|e| err(ErrorCode::Invalid, format!("bad parameters: {e}")))
}

/// A letter that passed every check, ready for its handler.
pub struct Checked {
    pub opened: OpenedLetter,
    pub me: BadgeBody,
    pub id: Identity,
    pub path: AuthzPath,
    pub cap: Capability,
}

/// Open + transport check (no policy yet).
pub fn open(
    agent: &Agent,
    letter: &Letter,
    via: &Via,
) -> Result<(OpenedLetter, Identity, BadgeBody), ErrorBody> {
    let (id, me) = agent
        .me()
        .map_err(|e| err(ErrorCode::Unavailable, e.to_string()))?;
    let root = id
        .root
        .clone()
        .ok_or_else(|| err(ErrorCode::Unavailable, "no trust anchor"))?;
    let opened = {
        let set = agent
            .revocations
            .read()
            .map_err(|_| err(ErrorCode::Internal, "lock"))?;
        let mut replay = agent
            .replay
            .lock()
            .map_err(|_| err(ErrorCode::Internal, "lock"))?;
        open_letter(
            letter,
            Me::Device(&id.device_id),
            &root,
            &set,
            &mut replay,
            crate::now(),
        )
        .map_err(|e| err(e.code(), e.to_string()))?
    };
    if let Via::Road { tls_key } = via {
        if opened.sender.pubkey() != tls_key {
            return Err(err(
                ErrorCode::BadSignature,
                "TLS key does not match the letter's badge",
            ));
        }
        if opened.sender.leaf.holder == HolderKind::Browser {
            return Err(err(
                ErrorCode::Forbidden,
                "browsers reach devices through the front desk",
            ));
        }
    }
    Ok((opened, id, me))
}

/// Policy + grant check for `cap`, with audit on refusal.
pub fn check(
    agent: &Agent,
    opened: OpenedLetter,
    id: Identity,
    me: BadgeBody,
    cap: Capability,
) -> Result<Checked, ErrorBody> {
    let grants = &agent.grants;
    match authorize(
        &opened,
        &me,
        cap,
        agent.policy_settings(),
        crate::now(),
        &|g| grants.is_revoked(g),
    ) {
        Ok(path) => Ok(Checked {
            opened,
            me,
            id,
            path,
            cap,
        }),
        Err(e) => {
            agent.audit.record(
                AuditKind::Denied,
                Some(opened.sender.device_id()),
                Some(&id.device_id),
                format!("refused {:?} ({cap}): {e}", opened.envelope.action),
                serde_json::json!({ "action": opened.envelope.action, "cap": cap }),
            );
            Err(err(e.code(), e.to_string()))
        }
    }
}

/// Map a file action to its capability (needs the folder and, for depot deletes, the owner).
pub fn files_cap(
    agent: &Agent,
    me: &BadgeBody,
    folder: &Folder,
    op: FileOp,
    caller: &hive_proto::DeviceId,
    rel: &str,
) -> Result<Capability, ErrorBody> {
    if !hive_proto::policy::folder_exists_on(folder, me.role) {
        return Err(err(
            ErrorCode::NotFound,
            "this folder does not exist on this device",
        ));
    }
    if let Folder::Client { c } = folder {
        // Only real private lines get a client folder.
        if !crate::lines_known(agent, c) {
            return Err(err(ErrorCode::NotFound, "no such client folder"));
        }
    }
    let owner = matches!(folder, Folder::Depot)
        && op == FileOp::Delete
        && agent
            .shelves
            .folder(folder, me.role)
            .is_ok_and(|s| agent.shelves.is_owner(&s, rel, caller));
    Ok(files_capability(
        folder,
        op,
        caller,
        owner || op != FileOp::Delete,
    ))
}

/// Handle one letter completely (the non-streaming actions).
pub async fn handle(
    agent: &Arc<Agent>,
    letter: Letter,
    via: Via,
    body: Option<Vec<u8>>,
) -> Outcome {
    let from = letter
        .envelope
        .decode_unverified()
        .map(|e| (e.from, e.id))
        .ok();
    let result = handle_inner(agent, &letter, &via, body).await;
    let id = agent.identity();
    let (reply_to, letter_id) = match &from {
        Some((f, i)) => (f.clone(), i.clone()),
        None => (
            hive_proto::DeviceId::parse("unknown").expect("valid"),
            hive_crypto::new_nonce(),
        ),
    };
    let (value, body) = match result {
        Ok((v, b)) => (Ok(v), b),
        Err(e) => (Err(e), None),
    };
    let reply = match id.as_ref().and_then(|i| i.letters()) {
        Some(b) => b.reply(&reply_to, &letter_id, value, crate::now()),
        None => {
            // Not set up: sign with the device key anyway so the caller can see who answered.
            let id = id.expect("handle is only reachable with an identity");
            id.key.sign(&Reply {
                v: hive_proto::PROTO_VERSION,
                in_reply_to: letter_id,
                from: id.device_id.clone(),
                to: reply_to,
                ok: false,
                error: Some(err(ErrorCode::Unavailable, "this device has no badge yet")),
                result: serde_json::Value::Null,
                issued_at: crate::now(),
            })
        }
    };
    Outcome { reply, body }
}

type Handled = Result<(serde_json::Value, Option<Vec<u8>>), ErrorBody>;

async fn handle_inner(
    agent: &Arc<Agent>,
    letter: &Letter,
    via: &Via,
    body: Option<Vec<u8>>,
) -> Handled {
    let (opened, id, me) = open(agent, letter, via)?;
    let env = opened.envelope.clone();
    let caller = opened.sender.device_id().clone();
    match env.action {
        Action::StatusGet => {
            check(agent, opened, id, me, Capability::View)?;
            Ok((crate::ops::own_status(agent).await, None))
        }
        Action::PsList => {
            check(agent, opened, id, me, Capability::View)?;
            let p: PsParams = params(&env.params).unwrap_or(PsParams { limit: None });
            let list = crate::ops::own_processes(p.limit)
                .await
                .map_err(|_| err(ErrorCode::Internal, "process list failed"))?;
            Ok((serde_json::to_value(list).unwrap_or_default(), None))
        }
        Action::FilesList => {
            let p: ListParams = params(&env.params)?;
            let cap = files_cap(agent, &me, &p.folder, FileOp::List, &caller, &p.path)?;
            let c = check(agent, opened, id, me, cap)?;
            let spec = agent
                .shelves
                .folder(&p.folder, c.me.role)
                .map_err(|e| err(e.code(), e.to_string()))?;
            let entries = agent
                .shelves
                .list(&spec, &p.path, &caller)
                .map_err(|e| err(e.code(), e.to_string()))?;
            let listing = hive_proto::ui::FileListing {
                device: c.me.device_id.clone(),
                entries,
                quota: agent.shelves.quota(&spec, &caller),
            };
            Ok((serde_json::to_value(listing).unwrap_or_default(), None))
        }
        Action::FilesGet => {
            let _busy = agent.busy.transfer().await;
            // Streaming over the road is done by the peer API; here only desk relays (small files).
            let p: GetParams = params(&env.params)?;
            let cap = files_cap(agent, &me, &p.folder, FileOp::Get, &caller, &p.path)?;
            let c = check(agent, opened, id, me, cap)?;
            let spec = agent
                .shelves
                .folder(&p.folder, c.me.role)
                .map_err(|e| err(e.code(), e.to_string()))?;
            let (mut f, size) = agent
                .shelves
                .open(&spec, &p.path, p.offset)
                .await
                .map_err(|e| err(e.code(), e.to_string()))?;
            if size > RELAY_FILE_MAX {
                return Err(err(
                    ErrorCode::TooLarge,
                    "too large for the front desk; use the road",
                ));
            }
            let mut data = Vec::with_capacity(size as usize);
            let mut limited = tokio::io::AsyncReadExt::take(&mut f, RELAY_FILE_MAX + 1);
            tokio::io::AsyncReadExt::read_to_end(&mut limited, &mut data)
                .await
                .map_err(|e| err(ErrorCode::Internal, e.to_string()))?;
            if data.len() as u64 > RELAY_FILE_MAX {
                return Err(err(ErrorCode::TooLarge, "file grew beyond relay limit"));
            }
            agent.audit.record(
                AuditKind::FileGet,
                Some(&caller),
                Some(&c.me.device_id),
                format!("get {} (via desk)", p.path),
                serde_json::json!({"size": size}),
            );
            // Device ↔ device: seal to the caller's key; browsers get plain bytes over TLS.
            let out = match c.opened.sender.leaf.enc_pubkey {
                Some(enc) if c.opened.sender.leaf.holder == HolderKind::Agent => {
                    let sealed = hive_crypto::seal::seal(&enc, &data, env.id.as_str().as_bytes());
                    serde_json::to_vec(&sealed).unwrap_or_default()
                }
                _ => data,
            };
            Ok((serde_json::json!({ "size": size }), Some(out)))
        }
        Action::FilesPut => {
            let _busy = agent.busy.transfer().await;
            let p: PutParams = params(&env.params)?;
            let cap = files_cap(agent, &me, &p.folder, FileOp::Put, &caller, &p.path)?;
            let c = check(agent, opened, id, me, cap)?;
            let raw = body.ok_or_else(|| err(ErrorCode::Invalid, "missing file bytes"))?;
            if p.size > RELAY_FILE_MAX || raw.len() > RELAY_SEALED_MAX {
                return Err(err(ErrorCode::TooLarge, "file exceeds relay limit"));
            }
            let data = if c.opened.sender.leaf.holder == HolderKind::Agent {
                let sealed: SealedFile = serde_json::from_slice(&raw)
                    .map_err(|_| err(ErrorCode::Invalid, "expected a sealed file"))?;
                hive_crypto::seal::open(&c.id.enc, &sealed, env.id.as_str().as_bytes())
                    .map_err(|e| err(e.code(), e.to_string()))?
            } else {
                raw
            };
            if data.len() as u64 != p.size {
                return Err(err(ErrorCode::Invalid, "relay file size mismatch"));
            }
            let r = put_bytes(agent, &c, &p, &data).await?;
            Ok((serde_json::to_value(r).unwrap_or_default(), None))
        }
        Action::FilesDelete => {
            let p: DeleteParams = params(&env.params)?;
            let cap = files_cap(agent, &me, &p.folder, FileOp::Delete, &caller, &p.path)?;
            let c = check(agent, opened, id, me, cap)?;
            let spec = agent
                .shelves
                .folder(&p.folder, c.me.role)
                .map_err(|e| err(e.code(), e.to_string()))?;
            let any = may_delete_entry(&p.folder, false, cap);
            agent
                .shelves
                .delete(&spec, &p.path, &caller, any)
                .map_err(|e| err(e.code(), e.to_string()))?;
            agent.audit.record(
                AuditKind::FileDelete,
                Some(&caller),
                Some(&c.me.device_id),
                format!("delete {}", p.path),
                serde_json::json!({"folder": p.folder}),
            );
            Ok((serde_json::Value::Null, None))
        }
        Action::ExecRun => {
            let p: ExecParams = params(&env.params)?;
            let c = check(agent, opened, id, me, Capability::Exec)?;
            never_twice(agent, &c)?;
            let result = run_exec(agent, &c, &p, None).await;
            Ok((serde_json::to_value(result).unwrap_or_default(), None))
        }
        Action::ExecCancel => {
            let p: ExecCancelParams = params(&env.params)?;
            check(agent, opened, id, me, Capability::Exec)?;
            let found = agent
                .execs
                .lock()
                .ok()
                .and_then(|m| m.get(p.exec_id.as_str()).cloned())
                .filter(|(owner, _)| owner == &caller);
            match found {
                Some((_, token)) => {
                    token.cancel();
                    Ok((serde_json::Value::Bool(true), None))
                }
                None => Err(err(ErrorCode::NotFound, "no such running command")),
            }
        }
        Action::ShellOpen => Err(err(
            ErrorCode::Invalid,
            "interactive terminals need the direct road",
        )),
        Action::GrantsList | Action::GrantsCreate | Action::GrantsRevoke => {
            let c = check(agent, opened, id, me, Capability::GrantsManage)?;
            crate::requests::grants_letter(agent, &c, env.action, &env.params).await
        }
        Action::RequestSubmit => {
            let c = check(agent, opened, id, me, Capability::Request)?;
            crate::requests::receive_request(agent, &c, &env.params).await
        }
        Action::RequestDecide => {
            crate::requests::receive_decision(agent, &opened, &id, &me, &env.params).await
        }
        Action::GrantDeliver => crate::requests::receive_grant(agent, &opened, &id, &env.params),
        Action::UpdateApply => {
            let c = check(agent, opened, id, me, Capability::Update)?;
            let p: hive_proto::release::UpdateApplyParams = params(&env.params)?;
            crate::update::apply_request(agent, &c, p).await
        }
        Action::NetDisconnect | Action::NetReconnect => {
            let c = check(agent, opened, id, me, Capability::Network)?;
            let stop = env.action == Action::NetDisconnect;
            let agent2 = agent.clone();
            // Answer first, then act, so the reply still makes it out.
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                if stop {
                    agent2.road.stop().await
                } else {
                    let me = agent2.identity().map(|i| i.device_id.to_string());
                    agent2.road.start(me.as_deref().unwrap_or_default()).await
                }
            });
            agent.audit.record(
                if stop {
                    AuditKind::Disconnect
                } else {
                    AuditKind::Reconnect
                },
                Some(&caller),
                Some(&c.me.device_id),
                if stop {
                    "road stopped on request"
                } else {
                    "road restarted on request"
                },
                serde_json::Value::Null,
            );
            Ok((serde_json::Value::Null, None))
        }
        a if a.is_server_action() => Err(err(
            ErrorCode::WrongRecipient,
            "this letter is for the front desk",
        )),
        _ => Err(err(ErrorCode::Invalid, "unsupported action")),
    }
}

/// Store bytes from a put (desk relay or local).
pub async fn put_bytes(
    agent: &Agent,
    c: &Checked,
    p: &PutParams,
    data: &[u8],
) -> Result<hive_proto::files::PutResult, ErrorBody> {
    let spec = agent
        .shelves
        .folder(&p.folder, c.me.role)
        .map_err(|e| err(e.code(), e.to_string()))?;
    let caller = c.opened.sender.device_id();
    let r = agent
        .shelves
        .put(
            &spec,
            &p.path,
            data.len() as u64,
            &p.sha256,
            caller,
            data,
            true,
            crate::now(),
        )
        .await
        .map_err(|e| err(e.code(), e.to_string()))?;
    after_put(agent, c, &r, &p.folder);
    Ok(r)
}

/// Audit + "someone left you a file" notification.
pub fn after_put(agent: &Agent, c: &Checked, r: &hive_proto::files::PutResult, folder: &Folder) {
    let caller = c.opened.sender.device_id();
    agent.audit.record(
        AuditKind::FilePut,
        Some(caller),
        Some(&c.me.device_id),
        format!("put {} ({} bytes)", r.path, r.size),
        serde_json::json!({ "folder": folder, "sha256": r.sha256, "via_grant": matches!(c.path, AuthzPath::Grant(_)) }),
    );
    if agent.settings().notify_file_arrived {
        agent.notify(
            hive_proto::ws::NotifyLevel::Info,
            "file_arrived",
            "收到文件",
            format!("{} 放了 {}", agent.directory.name_of(caller), r.path),
        );
    }
}

/// A command that may have started before this agent restarted is not run again: the caller
/// decides, knowing it may be half done. (When the note cannot be written the command still
/// runs; freeing a full disk must stay possible.)
pub fn never_twice(agent: &Agent, c: &Checked) -> Result<(), ErrorBody> {
    let id = c.opened.envelope.id.as_str();
    if agent.store.command_starts(id, crate::now()).unwrap_or(true) {
        return Ok(());
    }
    Err(err(
        ErrorCode::Replay,
        "the device restarted while this command ran; it was not run again",
    ))
}

/// Run a command for a checked letter (streams to `events` when given).
pub async fn run_exec(
    agent: &Agent,
    c: &Checked,
    p: &ExecParams,
    events: Option<tokio::sync::mpsc::Sender<hive_proto::exec::ExecEvent>>,
) -> hive_proto::exec::ExecResult {
    let _busy = agent.busy.exec().await;
    let token = tokio_util::sync::CancellationToken::new();
    let key = c.opened.envelope.id.as_str().to_string();
    if let Ok(mut m) = agent.execs.lock() {
        m.insert(
            key.clone(),
            (c.opened.sender.device_id().clone(), token.clone()),
        );
    }
    let started = crate::now();
    let result = crate::exec::run(p, agent.cfg.exec_user.as_deref(), token, events).await;
    if let Ok(mut m) = agent.execs.lock() {
        m.remove(&key);
    }
    let what = match (&p.script, p.argv.is_empty()) {
        (Some(s), _) => s.chars().take(200).collect::<String>(),
        (None, false) => p.argv.join(" ").chars().take(200).collect(),
        _ => String::new(),
    };
    agent.audit.record(
        AuditKind::Exec,
        Some(c.opened.sender.device_id()),
        Some(&c.me.device_id),
        format!(
            "exec \"{what}\" → {}",
            result
                .exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "killed".into())
        ),
        serde_json::json!({
            "started": started,
            "exit_code": result.exit_code,
            "timed_out": result.timed_out,
            "output_bytes": result.stdout_bytes + result.stderr_bytes,
            "output_sha256": result.output_sha256,
            "via_grant": matches!(c.path, AuthzPath::Grant(_)),
        }),
    );
    result
}
